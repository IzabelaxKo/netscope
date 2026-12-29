"""Unified full-scan orchestrator combining all NetScope diagnostic modules."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

try:
    from .dns_lookup import lookup_dns, lookup_ptr
    from .host_checker import HostChecker
    from .http_checker import SSRFError, check_http
    from .port_scanner import (
        PUBLIC_SCAN_PORTS,
        PublicTargetNotAllowed,
        _validate_max_workers,
        _validate_ports,
        _validate_target,
        _validate_timeout,
        resolve_target_address,
        scan_ports,
    )
    from .tls_checker import check_tls
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from dns_lookup import lookup_dns, lookup_ptr
    from host_checker import HostChecker
    from http_checker import SSRFError, check_http
    from port_scanner import (
        PUBLIC_SCAN_PORTS,
        PublicTargetNotAllowed,
        _validate_max_workers,
        _validate_ports,
        _validate_target,
        _validate_timeout,
        resolve_target_address,
        scan_ports,
    )
    from tls_checker import check_tls

DEFAULT_PORT_SCAN_PORTS: tuple[int, ...] = (22, 80, 443, 8080)
DEFAULT_HOST_PROBE_PORTS: tuple[int, ...] = (80, 443, 22, 8080)
DEFAULT_TLS_PORT = 443
DEFAULT_TIMEOUT_SECONDS = 3.0
DEFAULT_MAX_WORKERS = 20


def _skipped(reason: str) -> dict[str, Any]:
    """Build a consistent skipped-module marker."""
    return {"skipped": True, "reason": reason, "error": None}


def _parse_target_input(raw_target: str) -> tuple[str | None, ipaddress.IPv4Address | ipaddress.IPv6Address | None, str | None, str | None]:
    """Parse an asset target into (host, ip_obj, explicit_url, cidr_network)."""
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Target must be a non-empty string.")

    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported target URL: {raw_target!r}")
        normalized_host, ip_obj = _validate_target(parsed.hostname)
        return normalized_host, ip_obj, cleaned, None

    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid target network: {raw_target!r}") from exc
        if net.prefixlen == net.max_prefixlen:
            addr = net.network_address
            return str(addr), addr, None, cleaned
        return None, None, None, cleaned

    normalized_host, ip_obj = _validate_target(cleaned)
    return normalized_host, ip_obj, None, None


def _pick_resolved_ip(dns_result: dict[str, Any]) -> str | None:
    """Return the first A or AAAA IP resolved by lookup_dns, if any."""
    records = dns_result.get("records") if isinstance(dns_result, dict) else None
    if not isinstance(records, dict):
        return None
    for record_type in ("A", "AAAA"):
        entries = records.get(record_type)
        if isinstance(entries, list) and entries:
            value = entries[0].get("value") if isinstance(entries[0], dict) else None
            if isinstance(value, str) and value:
                return value
    return None


def _run_host_check(
    host: str,
    probe_ports: list[int],
    timeout: float,
    *,
    allow_public: bool = False,
) -> dict[str, Any]:
    """Execute HostChecker against a validated, IP-pinned target and wrap result."""
    connect_target = resolve_target_address(host, allow_public=allow_public)
    checker = HostChecker(ports=probe_ports)
    is_online, elapsed_seconds = checker.check_host_availability(connect_target, timeout=timeout)
    return {
        "target": host,
        "online": bool(is_online),
        "status": "Online" if is_online else "Offline",
        "probe_ports": probe_ports,
        "timeout": timeout,
        "response_time_ms": round(elapsed_seconds * 1000.0, 3),
        "error": None,
    }


def run_full_scan(
    target: str,
    *,
    ports: Iterable[int] = DEFAULT_PORT_SCAN_PORTS,
    probe_ports: Iterable[int] = DEFAULT_HOST_PROBE_PORTS,
    tls_port: int = DEFAULT_TLS_PORT,
    url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_workers: int = DEFAULT_MAX_WORKERS,
    allow_public: bool = False,
    modules: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Run single-host page diagnostic modules against a target and combine results.

    Modules combined (local ARP subnet scans are excluded):
    - host_check (HostChecker)
    - port_scan (scan_ports)
    - dns_lookup (lookup_dns)
    - ptr_lookup (lookup_ptr)
    - http_check (check_http)
    - tls_check (check_tls)
    Modules can be selected with `modules`; unsupported names are rejected.

    Raises:
        PublicTargetNotAllowed: If target resolves publicly without allow_public=True.
        ValueError: If target, url, ports, probe_ports, tls_port, timeout, or
            max_workers are invalid, or if target is a CIDR subnet.
    """
    validated_ports = _validate_ports(ports)
    validated_probe_ports = _validate_ports(probe_ports)
    validated_tls_port = _validate_ports([tls_port])[0]
    validated_timeout = _validate_timeout(timeout)
    validated_workers = _validate_max_workers(max_workers)
    supported_modules = frozenset({
        "host_check",
        "port_scan",
        "dns_lookup",
        "ptr_lookup",
        "http_check",
        "tls_check",
    })
    if modules is None:
        selected_modules = supported_modules
    else:
        if isinstance(modules, (str, bytes, bytearray)):
            raise ValueError("Modules must be an iterable of module names.")
        try:
            selected_modules = frozenset(modules)
        except TypeError as exc:
            raise ValueError("Modules must be an iterable of module names.") from exc
        unsupported = sorted(selected_modules - supported_modules)
        if unsupported:
            raise ValueError(f"Unsupported full-scan modules: {', '.join(unsupported)}.")
        if not selected_modules:
            raise ValueError("Modules must contain at least one module.")

    if allow_public and validated_tls_port not in PUBLIC_SCAN_PORTS:
        raise ValueError(
            "Public scans are limited to TCP ports 22, 80, 443, and 8080."
        )

    host, ip_obj, explicit_url, _cidr_network = _parse_target_input(target)
    if host is None:
        raise ValueError(
            "Full page scan does not support CIDR subnets; use host discovery for local subnets."
        )

    explicit_url_provided = url is not None
    if explicit_url_provided:
        if not isinstance(url, str) or not url.strip():
            raise ValueError("Explicit URL must be a non-empty string.")
        cleaned_explicit_url = url.strip()
    else:
        cleaned_explicit_url = None

    scan_start = time.perf_counter()

    modules: dict[str, dict[str, Any]] = {}

    if "host_check" in selected_modules:
        try:
            modules["host_check"] = _run_host_check(
                host,
                validated_probe_ports,
                validated_timeout,
                allow_public=allow_public,
            )
        except PublicTargetNotAllowed:
            raise
        except ValueError as exc:
            modules["host_check"] = _skipped(str(exc))

    if "port_scan" in selected_modules:
        try:
            modules["port_scan"] = scan_ports(
                host,
                validated_ports,
                timeout=validated_timeout,
                max_workers=validated_workers,
                allow_public=allow_public,
            )
        except PublicTargetNotAllowed:
            raise
        except ValueError as exc:
            modules["port_scan"] = _skipped(str(exc))

    if "dns_lookup" in selected_modules or "ptr_lookup" in selected_modules:
        if ip_obj is None:
            dns_res = lookup_dns(host, timeout=validated_timeout)
            if "dns_lookup" in selected_modules:
                modules["dns_lookup"] = dns_res
            resolved_ip = _pick_resolved_ip(dns_res)
            if "ptr_lookup" in selected_modules:
                if resolved_ip:
                    modules["ptr_lookup"] = lookup_ptr(resolved_ip, timeout=validated_timeout)
                else:
                    modules["ptr_lookup"] = _skipped("No A/AAAA IP resolved for PTR lookup.")
        else:
            if "dns_lookup" in selected_modules:
                modules["dns_lookup"] = _skipped("Target is an IP address; forward DNS lookup skipped.")
            if "ptr_lookup" in selected_modules:
                modules["ptr_lookup"] = lookup_ptr(host, timeout=validated_timeout)

    if "http_check" in selected_modules:
        host_for_url = f"[{host}]" if (ip_obj and ip_obj.version == 6) else host
        http_target_url = (
            cleaned_explicit_url
            if cleaned_explicit_url is not None
            else explicit_url or f"https://{host_for_url}/"
        )
        try:
            modules["http_check"] = check_http(http_target_url, timeout=validated_timeout)
        except SSRFError as exc:
            modules["http_check"] = _skipped(str(exc))
        except ValueError as exc:
            if explicit_url_provided:
                raise
            modules["http_check"] = _skipped(str(exc))

    if "tls_check" in selected_modules:
        try:
            modules["tls_check"] = check_tls(
                host,
                port=validated_tls_port,
                timeout=validated_timeout,
                allow_public=allow_public,
            )
        except PublicTargetNotAllowed:
            raise
        except ValueError as exc:
            modules["tls_check"] = _skipped(str(exc))

    completed_count = 0
    failed_count = 0
    skipped_count = 0
    for mod_result in modules.values():
        if mod_result.get("skipped"):
            skipped_count += 1
        elif mod_result.get("error"):
            failed_count += 1
        else:
            completed_count += 1

    top_error: str | None = None
    if completed_count == 0 and failed_count > 0:
        top_error = "All executed diagnostic modules failed."

    return {
        "target": host,
        "modules": modules,
        "summary": {
            "total_modules": len(modules),
            "completed": completed_count,
            "failed": failed_count,
            "skipped": skipped_count,
        },
        "total_duration_ms": round((time.perf_counter() - scan_start) * 1000.0, 3),
        "error": top_error,
    }
