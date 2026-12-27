"""Unit tests for backend/engine/dns_lookup.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from types import SimpleNamespace

import dns.exception
import dns.rdataclass
import dns.rdatatype
import dns.rdata
import dns.resolver
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from engine.dns_lookup import RECORD_TYPES, lookup_dns, lookup_ptr  # noqa: E402


class _FakeAnswer:
    """Minimal dnspython Answer stand-in backed by real rdata objects."""

    def __init__(self, record_type: str, values: list[str], ttl: int) -> None:
        rdtype = dns.rdatatype.from_text(record_type)
        self._records = [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, value) for value in values
        ]
        self.rrset = SimpleNamespace(ttl=ttl)

    def __iter__(self):
        return iter(self._records)


def _patch_resolver(monkeypatch: pytest.MonkeyPatch, outcomes: dict[tuple[str, str], object]) -> None:
    """Patch dns.resolver.Resolver to return scripted outcomes per (qname, rdtype)."""

    class _FakeResolver:
        def __init__(self) -> None:
            self.timeout = None
            self.lifetime = None

        def resolve(self, qname: str, rdtype: str, lifetime: float | None = None):
            assert self.timeout is not None
            assert self.lifetime is not None
            outcome = outcomes[(str(qname), str(rdtype))]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)


def test_lookup_dns_retrieves_all_record_types_with_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    """lookup_dns should return formatted, sorted, JSON-serializable records with TTLs."""
    outcomes = {
        ("example.com", "A"): _FakeAnswer("A", ["93.184.216.34"], ttl=300),
        ("example.com", "AAAA"): _FakeAnswer("AAAA", ["2606:2800:220:1:248:1893:25c8:1946"], ttl=300),
        ("example.com", "MX"): _FakeAnswer("MX", ["20 mx2.example.com.", "10 mx1.example.com."], ttl=600),
        ("example.com", "NS"): _FakeAnswer("NS", ["ns2.example.com.", "ns1.example.com."], ttl=172800),
        ("example.com", "CNAME"): _FakeAnswer("CNAME", ["alias.example.com."], ttl=120),
        ("example.com", "TXT"): _FakeAnswer("TXT", ['"v=spf1 -all"', '"hello" " world"'], ttl=3600),
    }
    _patch_resolver(monkeypatch, outcomes)

    result = lookup_dns("Example.COM.")

    assert result["domain"] == "example.com"
    assert result["error"] is None
    assert result["errors"] == {}
    assert isinstance(result["duration_ms"], float)
    assert set(result["records"].keys()) == set(RECORD_TYPES)
    assert result["records"]["A"] == [{"value": "93.184.216.34", "ttl": 300}]
    assert result["records"]["AAAA"] == [
        {"value": "2606:2800:220:1:248:1893:25c8:1946", "ttl": 300}
    ]
    assert result["records"]["MX"] == [
        {"priority": 10, "value": "mx1.example.com", "ttl": 600},
        {"priority": 20, "value": "mx2.example.com", "ttl": 600},
    ]
    assert result["records"]["NS"] == [
        {"value": "ns1.example.com", "ttl": 172800},
        {"value": "ns2.example.com", "ttl": 172800},
    ]
    assert result["records"]["CNAME"] == [{"value": "alias.example.com", "ttl": 120}]
    assert result["records"]["TXT"] == [
        {"value": "hello world", "ttl": 3600},
        {"value": "v=spf1 -all", "ttl": 3600},
    ]
    json.dumps(result)


def test_lookup_dns_handles_missing_records_errors_and_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing record types return empty lists while timeouts/errors are captured cleanly."""
    outcomes = {
        ("example.org", "A"): _FakeAnswer("A", ["1.2.3.4"], ttl=60),
        ("example.org", "AAAA"): dns.resolver.NoAnswer(),
        ("example.org", "MX"): dns.resolver.LifetimeTimeout(),
        ("example.org", "NS"): dns.resolver.NoAnswer(),
        ("example.org", "CNAME"): dns.resolver.NoAnswer(),
        ("example.org", "TXT"): dns.resolver.NoNameservers(),
    }
    _patch_resolver(monkeypatch, outcomes)

    result = lookup_dns("example.org", timeout=1.5)

    assert result["records"]["A"] == [{"value": "1.2.3.4", "ttl": 60}]
    assert result["records"]["AAAA"] == []
    assert result["records"]["NS"] == []
    assert result["records"]["CNAME"] == []
    assert "timed out" in result["errors"]["MX"]
    assert "TXT" in result["errors"]
    assert result["error"] is not None
    json.dumps(result)


def test_lookup_dns_handles_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    """NXDOMAIN stops querying further types and reports a clean domain-not-found error."""
    outcomes = {
        ("missing.example.invalid", "A"): dns.resolver.NXDOMAIN(),
    }
    _patch_resolver(monkeypatch, outcomes)

    result = lookup_dns("missing.example.invalid")

    assert all(result["records"][rtype] == [] for rtype in RECORD_TYPES)
    assert result["error"] is not None
    assert "NXDOMAIN" in result["error"]
    json.dumps(result)


def test_lookup_ptr_ipv4_and_ipv6(monkeypatch: pytest.MonkeyPatch) -> None:
    """lookup_ptr resolves IPv4 and IPv6 reverse DNS PTR records with TTL."""
    outcomes = {
        ("8.8.8.8.in-addr.arpa.", "PTR"): _FakeAnswer("PTR", ["dns.google."], ttl=3600),
        (
            "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.",
            "PTR",
        ): _FakeAnswer("PTR", ["dns.google."], ttl=3600),
    }
    _patch_resolver(monkeypatch, outcomes)

    v4 = lookup_ptr("8.8.8.8")
    assert v4["ip"] == "8.8.8.8"
    assert v4["reverse_name"] == "8.8.8.8.in-addr.arpa"
    assert v4["hostnames"] == ["dns.google"]
    assert v4["records"] == [{"value": "dns.google", "ttl": 3600}]
    assert v4["error"] is None
    json.dumps(v4)

    v6 = lookup_ptr("2001:4860:4860::8888")
    assert v6["ip"] == "2001:4860:4860::8888"
    assert v6["hostnames"] == ["dns.google"]
    assert v6["error"] is None
    json.dumps(v6)


def test_lookup_ptr_handles_missing_record_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing PTR returns empty hostnames without error; timeouts report an error."""
    outcomes = {
        ("1.0.168.192.in-addr.arpa.", "PTR"): dns.resolver.NXDOMAIN(),
        ("2.0.168.192.in-addr.arpa.", "PTR"): dns.exception.Timeout(),
    }
    _patch_resolver(monkeypatch, outcomes)

    missing = lookup_ptr("192.168.0.1")
    assert missing["hostnames"] == []
    assert missing["records"] == []
    assert missing["error"] is None

    timed_out = lookup_ptr("192.168.0.2", timeout=0.5)
    assert timed_out["hostnames"] == []
    assert timed_out["error"] is not None
    assert "timed out" in timed_out["error"]


@pytest.mark.parametrize("bad_domain", ["", "   ", "127.0.0.1", "https://example.com", "bad domain.com", 123])
def test_lookup_dns_rejects_invalid_domain(bad_domain) -> None:
    """Invalid domains or raw IPs should raise ValueError."""
    with pytest.raises(ValueError):
        lookup_dns(bad_domain)


@pytest.mark.parametrize("bad_ip", ["", "example.com", "999.999.999.999", "fe80::1%eth0", None])
def test_lookup_ptr_rejects_invalid_ip(bad_ip) -> None:
    """Invalid IP addresses should raise ValueError."""
    with pytest.raises(ValueError):
        lookup_ptr(bad_ip)


@pytest.mark.parametrize("bad_timeout", [0, -1.0, 10.0, float("nan"), True, "1.0"])
def test_invalid_timeout_raises_value_error(bad_timeout) -> None:
    """Out-of-range or non-numeric timeouts should raise ValueError."""
    with pytest.raises(ValueError):
        lookup_dns("example.com", timeout=bad_timeout)
    with pytest.raises(ValueError):
        lookup_ptr("127.0.0.1", timeout=bad_timeout)


def test_lookup_dns_supports_idn_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    """Internationalized domains are encoded via IDNA before querying."""
    punycode = "münchen.de".encode("idna").decode("ascii")
    outcomes = {
        (punycode, "A"): _FakeAnswer("A", ["192.0.2.1"], ttl=60),
        (punycode, "AAAA"): dns.resolver.NoAnswer(),
        (punycode, "MX"): dns.resolver.NoAnswer(),
        (punycode, "NS"): dns.resolver.NoAnswer(),
        (punycode, "CNAME"): dns.resolver.NoAnswer(),
        (punycode, "TXT"): dns.resolver.NoAnswer(),
    }
    _patch_resolver(monkeypatch, outcomes)

    result = lookup_dns("münchen.de")
    assert result["domain"] == punycode
    assert result["records"]["A"] == [{"value": "192.0.2.1", "ttl": 60}]


def test_lookup_dns_enforces_single_overall_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Once the shared deadline expires, remaining record types fail immediately."""
    from engine import dns_lookup

    called_types: list[str] = []
    clock = iter([100.0, 100.1, 102.5, 102.6, 102.7, 102.8, 102.9])
    monkeypatch.setattr(dns_lookup.time, "monotonic", lambda: next(clock))

    class _SlowResolver:
        def __init__(self) -> None:
            self.timeout = None
            self.lifetime = None

        def resolve(self, qname: str, rdtype: str, lifetime: float | None = None):
            called_types.append(str(rdtype))
            raise dns.resolver.LifetimeTimeout()

    monkeypatch.setattr(dns.resolver, "Resolver", _SlowResolver)

    result = lookup_dns("slow.example", timeout=1.0)

    assert called_types == ["A"]
    assert set(result["errors"].keys()) == set(RECORD_TYPES)
    assert all("timed out" in msg for msg in result["errors"].values())
