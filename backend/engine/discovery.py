"""Network host discovery: page/domain DNS discovery and local IPv4 ARP discovery."""

from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.resolver

try:
    from scapy.error import Scapy_Exception
    from scapy.layers.l2 import ARP, Ether
    from scapy.sendrecv import srp
except ImportError:  # pragma: no cover - optional dependency for local ARP discovery
    Scapy_Exception = Exception  # type: ignore[assignment,misc]
    ARP = None  # type: ignore[assignment]
    Ether = None  # type: ignore[assignment]
    srp = None  # type: ignore[assignment]

try:
    from .dns_lookup import lookup_ptr
    from .others import get_ip_range
    from .port_scanner import _is_allowed_target_address, _validate_target, _validate_timeout
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from dns_lookup import lookup_ptr
    from others import get_ip_range
    from port_scanner import _is_allowed_target_address, _validate_target, _validate_timeout

DEFAULT_TIMEOUT_SECONDS = 2.0
MIN_PREFIX_LENGTH = 22
MAX_TARGET_HOSTS = 1024
_MAX_HOSTNAME_WORKERS = 10
_HOSTNAME_LOOKUP_TIMEOUT_SECONDS = 1.0
COMMON_SUBDOMAINS: tuple[str, ...] = (
    "www",
    "api",
    "mail",
    "cdn",
    "app",
    "docs",
    "blog",
    "admin",
    "status",
    "m",
)


def _validate_network(network: str) -> ipaddress.IPv4Network:
    """Validate that network is a bounded, local/private IPv4 CIDR subnet."""
    if not isinstance(network, str):
        raise ValueError("Network must be a non-empty IPv4 CIDR string.")

    cleaned = network.strip()
    if not cleaned:
        raise ValueError("Network must not be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Network must not contain whitespace.")

    if "/" not in cleaned:
        raise ValueError(f"Network must include a CIDR prefix length (e.g. '192.168.1.0/24'): {network!r}")

    try:
        parsed = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 network {network!r}: {exc}") from exc

    if not isinstance(parsed, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 subnets are supported for ARP discovery.")

    if parsed.prefixlen < MIN_PREFIX_LENGTH or parsed.num_addresses > MAX_TARGET_HOSTS:
        raise ValueError(
            f"Network {str(parsed)!r} is too large: prefix length must be >= /{MIN_PREFIX_LENGTH} "
            f"(at most {MAX_TARGET_HOSTS} addresses)."
        )

    if not (
        _is_allowed_target_address(parsed.network_address)
        and _is_allowed_target_address(parsed.broadcast_address)
    ):
        raise ValueError(
            f"Network {str(parsed)!r} must be within a loopback or private local IPv4 range."
        )

    return parsed


def _resolve_hostname(
    ip: str,
    timeout: float = _HOSTNAME_LOOKUP_TIMEOUT_SECONDS,
) -> str | None:
    """Resolve an IP address to a hostname via bounded-timeout PTR lookup."""
    try:
        result = lookup_ptr(ip, timeout=timeout)
    except (ValueError, OSError):
        return None
    hostnames = result.get("hostnames")
    if not isinstance(hostnames, list) or not hostnames:
        return None
    cleaned = str(hostnames[0]).strip().rstrip(".")
    if not cleaned or cleaned == ip:
        return None
    return cleaned


def _validate_iface(iface: str | None) -> str | None:
    """Validate an optional network interface name."""
    if iface is None:
        return None
    if not isinstance(iface, str):
        raise ValueError("Interface name must be a non-empty string.")
    cleaned = iface.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"Invalid network interface name: {iface!r}")
    return cleaned


def _build_discovery_result(
    network: str,
    hosts: list[dict[str, Any]],
    scanned_hosts: int,
    scan_start: float,
    error: str | None = None,
) -> dict[str, Any]:
    """Assemble sorted, JSON-serializable discovery results with summary."""
    sorted_hosts = sorted(
        hosts,
        key=lambda item: (
            ipaddress.ip_address(item["ip"]).version,
            ipaddress.ip_address(item["ip"]),
        ),
    )
    return {
        "network": network,
        "hosts": sorted_hosts,
        "summary": {
            "discovered": len(sorted_hosts),
            "scanned_hosts": scanned_hosts,
        },
        "total_duration_ms": round((time.perf_counter() - scan_start) * 1000.0, 3),
        "error": error,
    }


def _extract_page_target(raw_target: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    """Extract and validate a hostname (IDNA-encoded) or IP literal from a URL/target."""
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Target must be a non-empty URL, hostname, or IP address.")

    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported target URL: {raw_target!r}")
        cleaned = parsed.hostname

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Target must not contain whitespace.")

    try:
        ascii_target = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid target hostname {raw_target!r}: {exc}") from exc

    normalized, ip_obj = _validate_target(ascii_target)
    if ip_obj is None:
        return normalized.removesuffix(".").lower(), None
    if getattr(ip_obj, "scope_id", None) is not None:
        raise ValueError(f"Invalid IPv6 address with scope ID: {raw_target!r}")
    return normalized, ip_obj


def _query_host_addresses(
    hostname: str,
    deadline: float,
    default_timeout: float,
    *,
    include_cname: bool = False,
) -> tuple[list[str], list[str], str | None, bool]:
    """Query A/AAAA (and optionally CNAME) records for a hostname under a shared deadline.

    Returns ``(ips, cnames, error_message, is_nxdomain)``.
    """
    ips: list[str] = []
    cnames: list[str] = []
    error_message: str | None = None
    is_nxdomain = False

    record_types = ("A", "AAAA", "CNAME") if include_cname else ("A", "AAAA")

    try:
        resolver = dns.resolver.Resolver()
    except dns.exception.DNSException as exc:
        return [], [], str(exc) or exc.__class__.__name__, False

    for rtype in record_types:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if error_message is None:
                error_message = f"DNS query timed out after {default_timeout}s"
            break
        resolver.timeout = min(default_timeout, remaining)
        resolver.lifetime = remaining
        try:
            answer = resolver.resolve(hostname, rtype, lifetime=remaining)
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            is_nxdomain = True
            break
        except dns.exception.Timeout:
            if error_message is None:
                error_message = f"DNS query timed out after {default_timeout}s"
        except dns.exception.DNSException as exc:
            if error_message is None:
                error_message = str(exc) or exc.__class__.__name__
        else:
            for rdata in answer:
                if rtype in ("A", "AAAA"):
                    ip_str = str(rdata.address)
                    if ip_str not in ips:
                        ips.append(ip_str)
                elif rtype == "CNAME":
                    target = str(rdata.target).rstrip(".").lower()
                    if target and target not in cnames:
                        cnames.append(target)

    return ips, cnames, error_message, is_nxdomain


def _append_unique_name(mapping: dict[str, list[str]], ip_str: str, name: str | None) -> None:
    """Associate a hostname with an IP while preserving order and deduplicating."""
    entries = mapping.setdefault(ip_str, [])
    if name:
        cleaned = name.strip().rstrip(".").lower()
        if cleaned and cleaned != ip_str and cleaned not in entries:
            entries.append(cleaned)


def discover_page_hosts(
    target: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    *,
    include_subdomains: bool = True,
) -> dict[str, Any]:
    """Discover hosts and IPs associated with a web page, domain, or IP address via DNS.

    Resolves A, AAAA, CNAME, and PTR records for the target — plus common
    subdomains (e.g. ``www``, ``api``, ``mail``) when ``target`` is a domain —
    and returns the same JSON shape as :func:`discover_hosts`.

    Args:
        target: HTTP(S) URL, domain/hostname, or IPv4/IPv6 address.
        timeout: Overall lookup timeout budget in seconds (0.1 to 5.0).
        include_subdomains: When True, also probe common subdomains for domains.

    Returns:
        A JSON-serializable dictionary with ``network``, ``hosts``, ``summary``,
        ``total_duration_ms``, and ``error``.

    Raises:
        ValueError: If ``target`` or ``timeout`` is invalid.
    """
    normalized_target, ip_obj = _extract_page_target(target)
    validated_timeout = _validate_timeout(timeout)

    scan_start = time.perf_counter()
    deadline = scan_start + validated_timeout
    hostnames_by_ip: dict[str, list[str]] = {}
    scanned_hosts = 1
    top_error: str | None = None

    if ip_obj is not None:
        ptr_name = _resolve_hostname(normalized_target, min(validated_timeout, _HOSTNAME_LOOKUP_TIMEOUT_SECONDS))
        _append_unique_name(hostnames_by_ip, normalized_target, ptr_name)
    else:
        ips, cnames, main_error, is_nxdomain = _query_host_addresses(
            normalized_target,
            deadline,
            validated_timeout,
            include_cname=True,
        )
        if is_nxdomain:
            return _build_discovery_result(
                normalized_target,
                [],
                scanned_hosts,
                scan_start,
                error=f"Domain does not exist (NXDOMAIN): {normalized_target}",
            )

        for ip_str in ips:
            _append_unique_name(hostnames_by_ip, ip_str, normalized_target)
            for cname in cnames:
                _append_unique_name(hostnames_by_ip, ip_str, cname)

        for cname in cnames:
            if deadline - time.monotonic() <= 0:
                break
            if cname == normalized_target:
                continue
            cname_ips, _nested, _err, _nx = _query_host_addresses(cname, deadline, validated_timeout)
            for ip_str in cname_ips:
                _append_unique_name(hostnames_by_ip, ip_str, cname)

        if include_subdomains and "." in normalized_target and deadline - time.monotonic() > 0:
            subdomains = [
                f"{sub}.{normalized_target}"
                for sub in COMMON_SUBDOMAINS
                if not normalized_target.startswith(f"{sub}.")
            ]
            scanned_hosts += len(subdomains)
            if subdomains:
                workers = min(_MAX_HOSTNAME_WORKERS, len(subdomains))
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    futures = {
                        sub_fqdn: executor.submit(
                            _query_host_addresses,
                            sub_fqdn,
                            deadline,
                            validated_timeout,
                        )
                        for sub_fqdn in subdomains
                    }
                    for sub_fqdn, future in futures.items():
                        sub_ips, _sub_cnames, _sub_err, _sub_nx = future.result()
                        for ip_str in sub_ips:
                            _append_unique_name(hostnames_by_ip, ip_str, sub_fqdn)

        if hostnames_by_ip:
            remaining = deadline - time.monotonic()
            if remaining >= 0.1:
                ptr_timeout = min(remaining, _HOSTNAME_LOOKUP_TIMEOUT_SECONDS)
                ip_list = list(hostnames_by_ip.keys())
                workers = min(_MAX_HOSTNAME_WORKERS, len(ip_list))
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    futures = {
                        ip_str: executor.submit(_resolve_hostname, ip_str, ptr_timeout)
                        for ip_str in ip_list
                    }
                    for ip_str, future in futures.items():
                        ptr_name = future.result()
                        _append_unique_name(hostnames_by_ip, ip_str, ptr_name)
        elif main_error:
            top_error = main_error

    hosts = [
        {
            "ip": ip_str,
            "mac": None,
            "hostname": ", ".join(names) if names else None,
        }
        for ip_str, names in hostnames_by_ip.items()
    ]

    return _build_discovery_result(
        normalized_target,
        hosts,
        scanned_hosts,
        scan_start,
        error=top_error,
    )


def discover_hosts(
    network: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    *,
    iface: str | None = None,
) -> dict[str, Any]:
    """Discover active devices on a local IPv4 subnet using ARP requests.

    Args:
        network: Local IPv4 CIDR subnet (e.g. '192.168.1.0/24', prefix >= /22).
        timeout: ARP response wait timeout in seconds (0.1 to 5.0).
        iface: Optional network interface name to pass to Scapy's ``srp``.

    Returns:
        A JSON-serializable dictionary containing the normalized subnet,
        discovered hosts (ip, mac, hostname), summary counts, total scan
        duration in milliseconds, and error message if any.

    Raises:
        ValueError: If network, timeout, or iface is invalid, non-local, or too large.
    """
    validated_network = _validate_network(network)
    validated_timeout = _validate_timeout(timeout)
    validated_iface = _validate_iface(iface)

    target_ips = get_ip_range(str(validated_network.network_address), validated_network.prefixlen)
    allowed_ip_set = set(target_ips)
    scan_start = time.perf_counter()

    if not target_ips:
        return _build_discovery_result(str(validated_network), [], 0, scan_start)

    if srp is None or Ether is None or ARP is None:
        return _build_discovery_result(
            str(validated_network),
            [],
            len(target_ips),
            scan_start,
            error="Host discovery is unavailable because the Scapy library is not installed on the server.",
        )

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ips)
    srp_kwargs: dict[str, Any] = {"timeout": validated_timeout, "verbose": False}
    if validated_iface is not None:
        srp_kwargs["iface"] = validated_iface

    try:
        answered, _unanswered = srp(packet, **srp_kwargs)
    except PermissionError as exc:
        return _build_discovery_result(
            str(validated_network),
            [],
            len(target_ips),
            scan_start,
            error=f"Permission denied during ARP discovery: {exc}",
        )
    except TimeoutError:
        return _build_discovery_result(
            str(validated_network),
            [],
            len(target_ips),
            scan_start,
            error=f"ARP discovery timed out after {validated_timeout}s",
        )
    except (Scapy_Exception, OSError) as exc:
        return _build_discovery_result(
            str(validated_network),
            [],
            len(target_ips),
            scan_start,
            error=f"ARP discovery failed: {exc}",
        )

    discovered_by_ip: dict[str, str] = {}
    for _sent, received in answered:
        ip_str = str(getattr(received, "psrc", "")).strip()
        mac_str = str(getattr(received, "hwsrc", "")).strip().lower()
        if not ip_str or not mac_str:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        if ip_obj not in validated_network or ip_str not in allowed_ip_set:
            continue
        discovered_by_ip.setdefault(ip_str, mac_str)

    ordered_ips = sorted(discovered_by_ip.keys(), key=ipaddress.IPv4Address)
    hostnames: dict[str, str | None] = {}
    if ordered_ips:
        hostname_timeout = min(validated_timeout, _HOSTNAME_LOOKUP_TIMEOUT_SECONDS)
        workers = min(_MAX_HOSTNAME_WORKERS, len(ordered_ips))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                ip_str: executor.submit(_resolve_hostname, ip_str, hostname_timeout)
                for ip_str in ordered_ips
            }
            for ip_str, future in futures.items():
                hostnames[ip_str] = future.result()

    hosts = [
        {
            "ip": ip_str,
            "mac": discovered_by_ip[ip_str],
            "hostname": hostnames.get(ip_str),
        }
        for ip_str in ordered_ips
    ]

    return _build_discovery_result(
        str(validated_network),
        hosts,
        len(target_ips),
        scan_start,
    )
