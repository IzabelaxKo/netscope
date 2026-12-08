"""SSRF-safe HTTP/HTTPS endpoint checker using httpx."""

from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

try:
    from .port_scanner import _validate_target, _validate_timeout
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from port_scanner import _validate_target, _validate_timeout

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_REDIRECTS = 5
_ALLOWED_SCHEMES = frozenset({"http", "https"})

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class SSRFError(ValueError):
    """Raised when a URL or redirect resolves to a blocked or unsafe network target."""


def _is_safe_ip(address: IPAddress) -> bool:
    """Return True only for globally routable unicast IP addresses."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_safe_ip(address.ipv4_mapped)
        if address.sixtofour is not None and not _is_safe_ip(address.sixtofour):
            return False
        if address.teredo is not None and (
            not _is_safe_ip(address.teredo[0]) or not _is_safe_ip(address.teredo[1])
        ):
            return False
        if address.is_site_local:
            return False

    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def _validate_url(raw_url: str) -> tuple[str, str, str, int | None, str, str, IPAddress | None]:
    """Validate an HTTP/HTTPS URL and return normalized components."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty.")

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("URL must not contain whitespace or control characters.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported URL scheme {parsed.scheme!r}: only HTTP and HTTPS are allowed.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials.")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError(f"URL is missing a valid hostname: {raw_url!r}")

    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"URL port {port} is out of range (1-65535).")

    try:
        ascii_host = raw_host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid URL hostname {raw_host!r}: {exc}") from exc

    normalized_host, ip_obj = _validate_target(ascii_host)
    if ip_obj is not None and getattr(ip_obj, "scope_id", None) is not None:
        raise ValueError(f"Invalid IPv6 address with scope ID: {raw_host!r}")

    path = parsed.path or "/"
    query = parsed.query
    host_for_netloc = f"[{normalized_host}]" if (ip_obj and ip_obj.version == 6) else normalized_host
    netloc = host_for_netloc if port is None else f"{host_for_netloc}:{port}"
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))

    return normalized_url, scheme, normalized_host, port, path, query, ip_obj


def _resolve_safe_ip(
    hostname: str,
    ip_obj: IPAddress | None,
    port: int,
) -> str:
    """Resolve hostname to a validated, globally routable IP address."""
    if ip_obj is not None:
        if not _is_safe_ip(ip_obj):
            raise SSRFError(f"Blocked unsafe IP address: {hostname}")
        return str(ip_obj)

    raw_entries = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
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
        raise socket.gaierror(f"No supported IPv4/IPv6 addresses found for {hostname!r}.")

    for _family, ip_str in candidates:
        resolved_ip = ipaddress.ip_address(ip_str)
        if not _is_safe_ip(resolved_ip):
            raise SSRFError(
                f"Blocked unsafe resolved IP address {ip_str!r} for hostname {hostname!r}."
            )

    candidates.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return candidates[0][1]


def _build_pinned_request(
    scheme: str,
    hostname: str,
    port: int | None,
    path: str,
    query: str,
    original_ip_obj: IPAddress | None,
    pinned_ip: str,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build an IP-pinned URL, Host header, and TLS SNI extension."""
    default_port = 80 if scheme == "http" else 443
    pinned_obj = ipaddress.ip_address(pinned_ip)

    connect_host = f"[{pinned_ip}]" if pinned_obj.version == 6 else pinned_ip
    connect_netloc = connect_host if port is None else f"{connect_host}:{port}"
    pinned_url = urlunsplit((scheme, connect_netloc, path, query, ""))

    orig_host = f"[{hostname}]" if (original_ip_obj and original_ip_obj.version == 6) else hostname
    host_header = orig_host if (port is None or port == default_port) else f"{orig_host}:{port}"

    extensions: dict[str, Any] = {}
    if scheme == "https" and original_ip_obj is None:
        extensions["sni_hostname"] = hostname

    return pinned_url, {"Host": host_header}, extensions


def _build_result(
    url: str,
    final_url: str,
    status_code: int | None,
    start_time: float,
    headers: dict[str, str],
    content_type: str | None,
    redirects: list[dict[str, Any]],
    error: str | None = None,
) -> dict[str, Any]:
    """Assemble a clean JSON-serializable HTTP check result dictionary."""
    return {
        "url": url,
        "final_url": final_url,
        "status_code": status_code,
        "response_time_ms": round((time.perf_counter() - start_time) * 1000.0, 3),
        "headers": headers,
        "content_type": content_type,
        "redirects": redirects,
        "error": error,
    }


def check_http(url: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Perform an SSRF-protected HTTP/HTTPS check using httpx.

    Args:
        url: Target HTTP or HTTPS URL.
        timeout: Request timeout in seconds (0.1 to 5.0).

    Returns:
        A JSON-serializable dictionary with status_code, response_time_ms,
        headers, content_type, final_url, redirects, and error.

    Raises:
        ValueError: If url or timeout is invalid, or if the URL/redirect
            resolves to a blocked non-global IP address or disallowed scheme.
    """
    initial_url, scheme, hostname, port, path, query, ip_obj = _validate_url(url)
    validated_timeout = _validate_timeout(timeout)

    start = time.perf_counter()
    redirects: list[dict[str, Any]] = []
    current_url = initial_url
    current_parts = (scheme, hostname, port, path, query, ip_obj)

    with httpx.Client(
        trust_env=False,
        verify=True,
        follow_redirects=False,
        timeout=httpx.Timeout(validated_timeout),
    ) as client:
        while True:
            cur_scheme, cur_host, cur_port, cur_path, cur_query, cur_ip_obj = current_parts
            default_port = 80 if cur_scheme == "http" else 443
            effective_port = cur_port or default_port

            try:
                pinned_ip = _resolve_safe_ip(cur_host, cur_ip_obj, effective_port)
            except SSRFError:
                raise
            except (socket.gaierror, OSError) as exc:
                return _build_result(
                    initial_url,
                    current_url,
                    None,
                    start,
                    {},
                    None,
                    redirects,
                    error=f"DNS resolution failed for {cur_host!r}: {exc}",
                )

            pinned_url, req_headers, extensions = _build_pinned_request(
                cur_scheme,
                cur_host,
                cur_port,
                cur_path,
                cur_query,
                cur_ip_obj,
                pinned_ip,
            )

            try:
                with client.stream(
                    "GET",
                    pinned_url,
                    headers=req_headers,
                    extensions=extensions,
                ) as response:
                    status_code = int(response.status_code)
                    headers = dict(response.headers)
                    content_type = response.headers.get("content-type")
                    is_redirect = response.is_redirect
                    location = response.headers.get("location", "")
            except httpx.TimeoutException:
                return _build_result(
                    initial_url,
                    current_url,
                    None,
                    start,
                    {},
                    None,
                    redirects,
                    error=f"HTTP request timed out after {validated_timeout}s",
                )
            except httpx.HTTPError as exc:
                return _build_result(
                    initial_url,
                    current_url,
                    None,
                    start,
                    {},
                    None,
                    redirects,
                    error=f"HTTP request failed: {exc}",
                )

            if not is_redirect:
                return _build_result(
                    initial_url,
                    current_url,
                    status_code,
                    start,
                    headers,
                    content_type,
                    redirects,
                )

            if len(redirects) >= MAX_REDIRECTS:
                return _build_result(
                    initial_url,
                    current_url,
                    status_code,
                    start,
                    headers,
                    content_type,
                    redirects,
                    error=f"Maximum redirect limit ({MAX_REDIRECTS}) exceeded",
                )

            resolved_next = urljoin(current_url, location.strip())
            try:
                (
                    next_url,
                    next_scheme,
                    next_host,
                    next_port,
                    next_path,
                    next_query,
                    next_ip_obj,
                ) = _validate_url(resolved_next)
            except ValueError as exc:
                raise SSRFError(f"Blocked unsafe redirect destination {resolved_next!r}: {exc}") from exc

            redirects.append(
                {
                    "url": current_url,
                    "status_code": status_code,
                    "location": next_url,
                }
            )
            current_url = next_url
            current_parts = (
                next_scheme,
                next_host,
                next_port,
                next_path,
                next_query,
                next_ip_obj,
            )
