"""TLS certificate and connection checker using Python ssl and socket."""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import time
from typing import Any

try:
    from .port_scanner import (
        PUBLIC_SCAN_PORTS,
        PublicTargetNotAllowed,
        _validate_ports,
        _validate_target,
        _validate_timeout,
        resolve_target_address,
    )
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from port_scanner import (
        PUBLIC_SCAN_PORTS,
        PublicTargetNotAllowed,
        _validate_ports,
        _validate_target,
        _validate_timeout,
        resolve_target_address,
    )

DEFAULT_TLS_PORT = 443
DEFAULT_TIMEOUT_SECONDS = 5.0


def _validate_hostname(hostname: str) -> str:
    """Validate and normalize a target hostname or IP address for TLS checking."""
    cleaned, ip_obj = _validate_target(hostname)
    if ip_obj is not None:
        if getattr(ip_obj, "scope_id", None) is not None:
            raise ValueError(f"Invalid IPv6 address with scope ID: {hostname!r}")
        return cleaned
    normalized = cleaned[:-1] if cleaned.endswith(".") else cleaned
    return normalized.lower()


def _parse_rdn(rdn_sequence: tuple[Any, ...] | None) -> dict[str, str]:
    """Convert an ssl certificate RDN tuple sequence into a flat dictionary."""
    if not rdn_sequence:
        return {}
    parsed: dict[str, str] = {}
    for rdn in rdn_sequence:
        for attr in rdn:
            if not isinstance(attr, (tuple, list)) or len(attr) != 2:
                continue
            key, value = str(attr[0]), str(attr[1])
            parsed[key] = f"{parsed[key]}, {value}" if key in parsed else value
    return parsed


def _parse_san(san_entries: tuple[Any, ...] | None) -> list[str]:
    """Extract deduplicated Subject Alternative Name values preserving order."""
    if not san_entries:
        return []
    values: list[str] = []
    seen: set[str] = set()
    for entry in san_entries:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        value = str(entry[1])
        if value not in seen:
            seen.add(value)
            values.append(value)
    return values


def _parse_expiry(
    not_after: str | None,
    now: datetime.datetime | None = None,
) -> tuple[str | None, int | None]:
    """Parse an ssl certificate notAfter timestamp into ISO 8601 UTC and days remaining."""
    if not not_after:
        return None, None
    timestamp = ssl.cert_time_to_seconds(not_after)
    expiry_dt = datetime.datetime.fromtimestamp(timestamp, tz=datetime.UTC)
    current_dt = now or datetime.datetime.now(datetime.UTC)
    days_until_expiry = (expiry_dt - current_dt).days
    return expiry_dt.isoformat(), days_until_expiry


def _build_result(
    hostname: str,
    port: int,
    start_time: float,
    *,
    valid: bool = False,
    issuer: dict[str, str] | None = None,
    subject: dict[str, str] | None = None,
    san: list[str] | None = None,
    expires_at: str | None = None,
    days_until_expiry: int | None = None,
    tls_version: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable TLS inspection result dictionary."""
    return {
        "hostname": hostname,
        "port": port,
        "valid": valid,
        "issuer": issuer,
        "subject": subject,
        "san": san if san is not None else [],
        "expires_at": expires_at,
        "days_until_expiry": days_until_expiry,
        "tls_version": tls_version,
        "response_time_ms": round((time.perf_counter() - start_time) * 1000.0, 3),
        "error": error,
    }


def check_tls(
    hostname: str,
    port: int = DEFAULT_TLS_PORT,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    *,
    allow_public: bool = False,
) -> dict[str, Any]:
    """Validate a host's TLS certificate and retrieve certificate metadata.

    Args:
        hostname: Target domain/hostname or IP address.
        port: TCP port number (1 to 65535, default 443).
        timeout: Connection and handshake timeout in seconds (0.1 to 5.0).
        allow_public: Whether scanning a globally routable target is authorized.

    Returns:
        A JSON-serializable dictionary containing validation status, issuer,
        subject, SAN list, expiration date (ISO 8601 UTC), days until expiry,
        negotiated TLS version, response time in milliseconds, and error info.

    Raises:
        PublicTargetNotAllowed: If target resolves publicly without allow_public=True.
        ValueError: If hostname, port, timeout, or target policy is invalid.
    """
    normalized_host = _validate_hostname(hostname)
    validated_port = _validate_ports([port])[0]
    validated_timeout = _validate_timeout(timeout)

    start = time.perf_counter()

    try:
        pinned_ip = resolve_target_address(normalized_host, allow_public=allow_public)
    except PublicTargetNotAllowed:
        raise
    except ValueError as exc:
        if isinstance(exc.__cause__, socket.gaierror):
            return _build_result(
                normalized_host,
                validated_port,
                start,
                error=f"DNS resolution failed for {normalized_host!r}: {exc.__cause__}",
            )
        raise

    if ipaddress.ip_address(pinned_ip).is_global and validated_port not in PUBLIC_SCAN_PORTS:
        raise ValueError(
            "Public scans are limited to TCP ports 22, 80, 443, and 8080."
        )

    context = ssl.create_default_context()

    try:
        with socket.create_connection((pinned_ip, validated_port), timeout=validated_timeout) as raw_sock:
            raw_sock.settimeout(validated_timeout)
            with context.wrap_socket(raw_sock, server_hostname=normalized_host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                tls_version = tls_sock.version()
    except (ssl.SSLCertVerificationError, ssl.CertificateError) as exc:
        detail = getattr(exc, "verify_message", None) or str(exc)
        return _build_result(
            normalized_host,
            validated_port,
            start,
            error=f"TLS certificate verification failed: {detail}",
        )
    except TimeoutError:
        return _build_result(
            normalized_host,
            validated_port,
            start,
            error=f"TLS connection timed out after {validated_timeout}s",
        )
    except ssl.SSLError as exc:
        return _build_result(
            normalized_host,
            validated_port,
            start,
            error=f"TLS handshake failed: {exc}",
        )
    except socket.gaierror as exc:
        return _build_result(
            normalized_host,
            validated_port,
            start,
            error=f"DNS resolution failed for {normalized_host!r}: {exc}",
        )
    except OSError as exc:
        return _build_result(
            normalized_host,
            validated_port,
            start,
            error=f"TLS connection failed: {exc}",
        )

    issuer = _parse_rdn(cert.get("issuer"))
    subject = _parse_rdn(cert.get("subject"))
    san = _parse_san(cert.get("subjectAltName"))
    expires_at, days_until_expiry = _parse_expiry(cert.get("notAfter"))

    return _build_result(
        normalized_host,
        validated_port,
        start,
        valid=True,
        issuer=issuer,
        subject=subject,
        san=san,
        expires_at=expires_at,
        days_until_expiry=days_until_expiry,
        tls_version=tls_version,
    )
