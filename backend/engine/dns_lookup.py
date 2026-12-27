"""DNS and reverse-DNS lookup utilities using dnspython."""

from __future__ import annotations

import time
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename

try:
    from .port_scanner import _validate_target, _validate_timeout
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from port_scanner import _validate_target, _validate_timeout

RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "CNAME", "TXT")
DEFAULT_TIMEOUT_SECONDS = 3.0


def _validate_domain(domain: str) -> str:
    """Validate and normalize a domain name (including IDNs), rejecting raw IP addresses."""
    if not isinstance(domain, str):
        raise ValueError("Domain must be a non-empty string.")
    cleaned = domain.strip()
    if not cleaned:
        raise ValueError("Domain must not be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Domain must not contain whitespace.")
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid domain name {domain!r}: {exc}") from exc

    normalized, ip_obj = _validate_target(ascii_domain)
    if ip_obj is not None:
        raise ValueError(f"Domain must be a valid hostname, not an IP address: {domain!r}")
    return normalized.removesuffix(".").lower()


def _validate_ip(ip: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    cleaned, ip_obj = _validate_target(ip)
    if ip_obj is None or getattr(ip_obj, "scope_id", None) is not None:
        raise ValueError(f"Invalid IPv4/IPv6 address: {ip!r}")
    return cleaned


def _create_resolver(timeout: float) -> dns.resolver.Resolver:
    """Create an isolated dnspython Resolver configured with the given timeout."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


def _extract_ttl(answer: dns.resolver.Answer) -> int:
    """Extract an integer TTL from a dnspython Answer object."""
    rrset = getattr(answer, "rrset", None)
    if rrset is not None:
        return int(rrset.ttl)
    chaining = getattr(answer, "chaining_result", None)
    if chaining is not None and chaining.minimum_ttl is not None:
        return int(chaining.minimum_ttl)
    return 0


def _format_rdata(record_type: str, rdata: Any, ttl: int) -> dict[str, Any]:
    """Convert a dnspython rdata instance into a JSON-serializable dictionary."""
    if record_type in ("A", "AAAA"):
        return {"value": str(rdata.address), "ttl": ttl}
    if record_type == "MX":
        return {
            "priority": int(rdata.preference),
            "value": str(rdata.exchange).rstrip("."),
            "ttl": ttl,
        }
    if record_type in ("NS", "CNAME", "PTR"):
        return {"value": str(rdata.target).rstrip("."), "ttl": ttl}
    if record_type == "TXT":
        text = b"".join(rdata.strings).decode("utf-8", errors="replace")
        return {"value": text, "ttl": ttl}
    raise ValueError(f"Unsupported DNS record type: {record_type!r}")


def _sort_records(record_type: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort formatted DNS records deterministically."""
    if record_type == "MX":
        return sorted(items, key=lambda item: (item["priority"], item["value"]))
    return sorted(items, key=lambda item: item["value"])


def _format_dns_error(exc: dns.exception.DNSException, timeout: float) -> str:
    """Convert a dnspython exception into a readable error message."""
    if isinstance(exc, dns.exception.Timeout):
        return f"DNS query timed out after {timeout}s"
    return str(exc) or exc.__class__.__name__


def lookup_dns(domain: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Retrieve A, AAAA, MX, NS, CNAME, and TXT DNS records with TTL for a domain.

    Args:
        domain: Target domain/hostname to query.
        timeout: Query timeout in seconds (0.1 to 5.0).

    Returns:
        A JSON-serializable dictionary containing the normalized domain,
        per-type record lists with TTLs, per-type errors, top-level error
        summary (if any), and elapsed duration in milliseconds.

    Raises:
        ValueError: If domain or timeout is invalid.
    """
    normalized_domain = _validate_domain(domain)
    validated_timeout = _validate_timeout(timeout)

    start = time.perf_counter()
    records: dict[str, list[dict[str, Any]]] = {rtype: [] for rtype in RECORD_TYPES}
    errors: dict[str, str] = {}
    top_error: str | None = None

    try:
        resolver = _create_resolver(validated_timeout)
    except dns.exception.DNSException as exc:
        top_error = _format_dns_error(exc, validated_timeout)
        return {
            "domain": normalized_domain,
            "records": records,
            "errors": errors,
            "error": top_error,
            "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
        }

    deadline = time.monotonic() + validated_timeout
    for record_type in RECORD_TYPES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors[record_type] = f"DNS query timed out after {validated_timeout}s"
            continue
        resolver.timeout = min(validated_timeout, remaining)
        resolver.lifetime = remaining
        try:
            answer = resolver.resolve(
                normalized_domain,
                record_type,
                lifetime=remaining,
            )
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            top_error = f"Domain does not exist (NXDOMAIN): {normalized_domain}"
            break
        except dns.exception.DNSException as exc:
            errors[record_type] = _format_dns_error(exc, validated_timeout)
        else:
            ttl = _extract_ttl(answer)
            formatted = [_format_rdata(record_type, rdata, ttl) for rdata in answer]
            records[record_type] = _sort_records(record_type, formatted)

    if top_error is None and errors:
        top_error = "; ".join(f"{rtype}: {msg}" for rtype, msg in errors.items())

    return {
        "domain": normalized_domain,
        "records": records,
        "errors": errors,
        "error": top_error,
        "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }


def lookup_ptr(ip: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Perform a reverse DNS (PTR) lookup for an IPv4 or IPv6 address.

    Args:
        ip: Target IPv4 or IPv6 address.
        timeout: Query timeout in seconds (0.1 to 5.0).

    Returns:
        A JSON-serializable dictionary containing the normalized IP, reverse
        lookup name, resolved hostnames, PTR records with TTLs, error message
        (if any), and elapsed duration in milliseconds.

    Raises:
        ValueError: If ip or timeout is invalid.
    """
    normalized_ip = _validate_ip(ip)
    validated_timeout = _validate_timeout(timeout)

    start = time.perf_counter()
    reverse_name = str(dns.reversename.from_address(normalized_ip))
    records: list[dict[str, Any]] = []
    error: str | None = None

    try:
        resolver = _create_resolver(validated_timeout)
        answer = resolver.resolve(reverse_name, "PTR", lifetime=validated_timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except dns.exception.DNSException as exc:
        error = _format_dns_error(exc, validated_timeout)
    else:
        ttl = _extract_ttl(answer)
        records = _sort_records("PTR", [_format_rdata("PTR", rdata, ttl) for rdata in answer])

    return {
        "ip": normalized_ip,
        "reverse_name": reverse_name.rstrip("."),
        "hostnames": [item["value"] for item in records],
        "records": records,
        "error": error,
        "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
    }
