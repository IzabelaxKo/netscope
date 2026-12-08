"""Local IPv4 network host discovery using ARP requests via Scapy."""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from scapy.error import Scapy_Exception
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

try:
    from .others import get_ip_range
    from .port_scanner import _is_allowed_target_address, _validate_timeout
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from others import get_ip_range
    from port_scanner import _is_allowed_target_address, _validate_timeout

DEFAULT_TIMEOUT_SECONDS = 2.0
MIN_PREFIX_LENGTH = 22
MAX_TARGET_HOSTS = 1024
_MAX_HOSTNAME_WORKERS = 10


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


def _resolve_hostname(ip: str) -> str | None:
    """Resolve an IP address to a hostname when available, returning None on failure."""
    try:
        hostname, _aliases, _addrs = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return None
    cleaned = hostname.strip().rstrip(".")
    if not cleaned or cleaned == ip:
        return None
    return cleaned


def _build_discovery_result(
    network: str,
    hosts: list[dict[str, Any]],
    scanned_hosts: int,
    scan_start: float,
    error: str | None = None,
) -> dict[str, Any]:
    """Assemble sorted, JSON-serializable ARP discovery results with summary."""
    sorted_hosts = sorted(hosts, key=lambda item: ipaddress.IPv4Address(item["ip"]))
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


def discover_hosts(
    network: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Discover active devices on a local IPv4 subnet using ARP requests.

    Args:
        network: Local IPv4 CIDR subnet (e.g. '192.168.1.0/24', prefix >= /22).
        timeout: ARP response wait timeout in seconds (0.1 to 5.0).

    Returns:
        A JSON-serializable dictionary containing the normalized subnet,
        discovered hosts (ip, mac, hostname), summary counts, total scan
        duration in milliseconds, and error message if any.

    Raises:
        ValueError: If network or timeout is invalid, non-local, or too large.
    """
    validated_network = _validate_network(network)
    validated_timeout = _validate_timeout(timeout)

    target_ips = get_ip_range(str(validated_network.network_address), validated_network.prefixlen)
    allowed_ip_set = set(target_ips)
    scan_start = time.perf_counter()

    if not target_ips:
        return _build_discovery_result(str(validated_network), [], 0, scan_start)

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ips)

    try:
        answered, _unanswered = srp(packet, timeout=validated_timeout, verbose=False)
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
        workers = min(_MAX_HOSTNAME_WORKERS, len(ordered_ips))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {ip_str: executor.submit(_resolve_hostname, ip_str) for ip_str in ordered_ips}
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
