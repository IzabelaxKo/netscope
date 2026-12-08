"""TCP port scanner for local targets and explicitly approved public hosts."""

from __future__ import annotations

import errno
import ipaddress
import math
import re
import socket
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

MIN_PORT = 1
MAX_PORT = 65535
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 5.0
MIN_WORKERS = 1
MAX_WORKERS = 20
PUBLIC_SCAN_PORTS = frozenset({22, 80, 443, 8080})


class PublicTargetNotAllowed(ValueError):
    """Raised when a public target is scanned without explicit authorization."""

_ALLOWED_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_CLOSED_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "WSAECONNREFUSED", None),
        111,
        10061,
    )
    if code is not None
)


def _validate_target(target: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    """Validate a target IPv4/IPv6 address or RFC 1123 hostname."""
    if not isinstance(target, str):
        raise ValueError("Target must be a non-empty string.")

    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target must not be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Target must not contain whitespace.")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj), ip_obj
    except ValueError:
        pass

    if any(sep in cleaned for sep in ("://", "/", ":", "@", "?", "#")):
        raise ValueError(f"Invalid target hostname or IP address: {target!r}")

    hostname = cleaned[:-1] if cleaned.endswith(".") else cleaned
    if not hostname or len(hostname) > 253:
        raise ValueError(f"Invalid target hostname length: {target!r}")

    labels = hostname.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Invalid target hostname: {target!r}")

    # Reject malformed numeric IP-like targets such as '999.999.999.999' or '127.0.0'.
    if labels[-1].isdigit():
        raise ValueError(f"Invalid target IP address or hostname: {target!r}")

    return cleaned, None


def _validate_ports(ports: Iterable[int]) -> list[int]:
    """Validate explicitly provided ports and return sorted unique port numbers."""
    if isinstance(ports, (str, bytes, bytearray, dict)):
        raise ValueError("Ports must be an iterable of integers (1-65535).")

    try:
        iterator = iter(ports)
    except TypeError as exc:
        raise ValueError("Ports must be an iterable of integers (1-65535).") from exc

    validated: set[int] = set()
    for port in iterator:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"Invalid port {port!r}: must be an integer between {MIN_PORT} and {MAX_PORT}.")
        if not (MIN_PORT <= port <= MAX_PORT):
            raise ValueError(f"Port {port} out of range: must be between {MIN_PORT} and {MAX_PORT}.")
        validated.add(port)

    if not validated:
        raise ValueError("Ports must contain at least one port number.")

    return sorted(validated)


def _validate_timeout(timeout: float) -> float:
    """Validate per-port connection timeout in seconds (0.1 to 5.0)."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("Timeout must be a number between 0.1 and 5.0 seconds.")

    timeout_float = float(timeout)
    if not math.isfinite(timeout_float) or not (MIN_TIMEOUT_SECONDS <= timeout_float <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"Timeout {timeout!r} out of range: must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
        )

    return timeout_float


def _validate_max_workers(max_workers: int) -> int:
    """Validate worker thread limit (1 to 20)."""
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError(f"max_workers must be an integer between {MIN_WORKERS} and {MAX_WORKERS}.")

    if not (MIN_WORKERS <= max_workers <= MAX_WORKERS):
        raise ValueError(f"max_workers {max_workers} out of range: must be between {MIN_WORKERS} and {MAX_WORKERS}.")

    return max_workers


def _resolve_target_addresses(
    target: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    *,
    allow_public: bool = False,
) -> list[tuple[socket.AddressFamily, str]]:
    """Resolve a target into deduplicated (address_family, IP) pairs."""
    if ip_obj is not None:
        if allow_public and ip_obj.is_global:
            pass
        elif allow_public:
            raise ValueError("An approved public target must resolve to a public IP address.")
        elif _is_allowed_target_address(ip_obj):
            pass
        elif ip_obj.is_global:
            raise PublicTargetNotAllowed(
                "Public targets require an active administrator authorization."
            )
        else:
            raise ValueError(
                "Target must be a loopback, private-network, or authorized public IP address."
            )
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return [(family, str(ip_obj))]

    raw_entries = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    candidates: list[tuple[socket.AddressFamily, str]] = []
    seen: set[tuple[socket.AddressFamily, str]] = set()

    for family, _socktype, _proto, _canonname, sockaddr in raw_entries:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = str(sockaddr[0])
        key = (family, ip_str)
        if key not in seen:
            seen.add(key)
            candidates.append(key)

    if not candidates:
        raise socket.gaierror(f"No supported IPv4/IPv6 addresses found for {target!r}.")

    resolved_addresses = [ipaddress.ip_address(ip_str) for _, ip_str in candidates]
    if allow_public:
        if not all(address.is_global for address in resolved_addresses):
            raise ValueError("An approved public hostname must resolve exclusively to public IP addresses.")
    elif any(address.is_global for address in resolved_addresses):
        raise PublicTargetNotAllowed(
            "Public targets require an active administrator authorization."
        )
    elif any(not _is_allowed_target_address(address) for address in resolved_addresses):
        raise ValueError(
            "Target hostname must resolve exclusively to loopback or private-network IP addresses."
        )

    # Prefer IPv4 before IPv6 when both exist (e.g., localhost on Windows) while keeping fallback.
    candidates.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return candidates


def _is_allowed_target_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Allow loopback and private LAN addresses, but not public or link-local targets."""
    return address.is_loopback or any(
        address.version == network.version and address in network
        for network in _ALLOWED_NETWORKS
    )


def target_resolves_publicly(target: str) -> bool:
    """Return whether an IP or hostname resolves to at least one public address."""
    normalized_target, ip_obj = _validate_target(target)
    if ip_obj is not None:
        return ip_obj.is_global

    try:
        entries = socket.getaddrinfo(normalized_target, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(
            "The target hostname could not be resolved to verify scan authorization."
        ) from exc

    addresses = [
        ipaddress.ip_address(entry[4][0])
        for entry in entries
        if entry[0] in (socket.AF_INET, socket.AF_INET6)
    ]
    has_public_address = any(address.is_global for address in addresses)
    if has_public_address and not all(address.is_global for address in addresses):
        raise ValueError(
            "A public hostname must resolve exclusively to public IP addresses."
        )
    return has_public_address


def resolve_target_address(target: str, *, allow_public: bool = False) -> str:
    """Resolve a target to a validated address before making a TCP connection."""
    normalized_target, ip_obj = _validate_target(target)
    try:
        addresses = _resolve_target_addresses(
            normalized_target,
            ip_obj,
            allow_public=allow_public,
        )
    except OSError as exc:
        raise ValueError(
            f"Target hostname could not be resolved: {normalized_target!r}."
        ) from exc
    return addresses[0][1]


def resolve_public_target_address(target: str) -> str:
    """Resolve an approved public target to a globally routable address."""
    address = resolve_target_address(target, allow_public=True)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("An approved public target must resolve to a public IP address.")
    return address


def _probe_address(
    family: socket.AddressFamily,
    ip_str: str,
    port: int,
    timeout: float,
) -> tuple[str, float, str | None]:
    """Attempt a single TCP connection and always close the socket."""
    sock: socket.socket | None = None
    start = time.perf_counter()
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip_str, port))
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return "open", elapsed_ms, None
    except ConnectionRefusedError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return "closed", elapsed_ms, str(exc)
    except TimeoutError:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return "unknown", elapsed_ms, "Connection timed out"
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        if exc.errno in _CLOSED_ERRNOS:
            return "closed", elapsed_ms, str(exc)
        return "unknown", elapsed_ms, str(exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _scan_single_port(
    addresses: list[tuple[socket.AddressFamily, str]],
    port: int,
    timeout: float,
) -> dict[str, Any]:
    """Scan a single port across resolved target addresses and classify its state."""
    total_start = time.perf_counter()
    best_state = "unknown"
    best_error: str | None = None

    for family, ip_str in addresses:
        state, elapsed_ms, error_msg = _probe_address(family, ip_str, port, timeout)
        if state == "open":
            return {
                "port": port,
                "state": "open",
                "response_time_ms": elapsed_ms,
                "error": None,
            }
        if len(addresses) == 1:
            return {
                "port": port,
                "state": state,
                "response_time_ms": elapsed_ms,
                "error": error_msg,
            }
        if state == "closed" or best_state == "unknown":
            best_state = state
            best_error = error_msg

    total_elapsed_ms = round((time.perf_counter() - total_start) * 1000.0, 3)
    return {
        "port": port,
        "state": best_state,
        "response_time_ms": total_elapsed_ms,
        "error": best_error,
    }


def _build_scan_result(
    target: str,
    resolved_ip: str | None,
    port_results: list[dict[str, Any]],
    scan_start: float,
    error: str | None = None,
) -> dict[str, Any]:
    """Assemble sorted, JSON-serializable scan output with summary counts."""
    sorted_results = sorted(port_results, key=lambda item: item["port"])
    total_duration_ms = round((time.perf_counter() - scan_start) * 1000.0, 3)
    counts = {"open": 0, "closed": 0, "unknown": 0}
    for item in sorted_results:
        counts[item["state"]] += 1

    return {
        "target": target,
        "resolved_ip": resolved_ip,
        "ports": sorted_results,
        "summary": {
            "total": len(sorted_results),
            **counts,
        },
        "total_duration_ms": total_duration_ms,
        "error": error,
    }


def scan_ports(
    target: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    max_workers: int = 20,
    *,
    allow_public: bool = False,
) -> dict[str, Any]:
    """Scan explicitly provided TCP ports on a target using a ThreadPoolExecutor.

    Args:
        target: Target IPv4/IPv6 address or hostname.
        ports: Iterable of explicit TCP port numbers in range 1-65535.
        timeout: Per-port connection timeout in seconds (0.1 to 5.0).
        max_workers: Maximum concurrent worker threads (1 to 20).

    Returns:
        A sorted, JSON-serializable dictionary with target info, per-port scan
        results, summary state counts, and total scan duration in milliseconds.

    Raises:
        ValueError: If target, ports, timeout, or max_workers are invalid.
    """
    normalized_target, ip_obj = _validate_target(target)
    validated_ports = _validate_ports(ports)
    validated_timeout = _validate_timeout(timeout)
    validated_workers = _validate_max_workers(max_workers)

    scan_start = time.perf_counter()

    try:
        addresses = _resolve_target_addresses(
            normalized_target,
            ip_obj,
            allow_public=allow_public,
        )
    except (socket.gaierror, OSError) as exc:
        dns_error = f"DNS resolution failed for {normalized_target!r}: {exc}"
        port_results = [
            {
                "port": port,
                "state": "unknown",
                "response_time_ms": 0.0,
                "error": dns_error,
            }
            for port in validated_ports
        ]
        return _build_scan_result(normalized_target, None, port_results, scan_start, error=dns_error)

    if any(ipaddress.ip_address(ip_str).is_global for _, ip_str in addresses):
        unsupported_ports = sorted(set(validated_ports) - PUBLIC_SCAN_PORTS)
        if unsupported_ports:
            raise ValueError(
                "Public scans are limited to TCP ports 22, 80, 443, and 8080."
            )

    effective_workers = min(validated_workers, len(validated_ports))
    port_results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=effective_workers) as executor:
        futures = {
            executor.submit(_scan_single_port, addresses, port, validated_timeout): port
            for port in validated_ports
        }
        for future in as_completed(futures):
            port = futures[future]
            try:
                port_results.append(future.result())
            except Exception as exc:  # Defensive fallback for unexpected worker errors
                port_results.append(
                    {
                        "port": port,
                        "state": "unknown",
                        "response_time_ms": 0.0,
                        "error": str(exc),
                    }
                )

    return _build_scan_result(normalized_target, addresses[0][1], port_results, scan_start)
