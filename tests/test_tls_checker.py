"""Unit tests for backend/engine/tls_checker.py using mocked ssl and socket."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
import socket
import ssl
import sys

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from engine import tls_checker  # noqa: E402
from engine.port_scanner import PublicTargetNotAllowed  # noqa: E402
from engine.tls_checker import check_tls  # noqa: E402


class _FakeRawSocket:
    """Minimal context-managed TCP socket mock."""

    def __init__(self) -> None:
        self.timeout_set = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout_set = timeout

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.closed = True


class _FakeTLSSocket:
    """Minimal context-managed SSLSocket mock."""

    def __init__(self, cert: dict, tls_version: str | None) -> None:
        self._cert = cert
        self._tls_version = tls_version
        self.closed = False

    def getpeercert(self) -> dict:
        return self._cert

    def version(self) -> str | None:
        return self._tls_version

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.closed = True


def test_check_tls_returns_valid_certificate_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """check_tls parses issuer, subject, SAN, expiry, days remaining, and TLS version."""
    future_dt = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30, hours=12)).replace(
        microsecond=0
    )
    not_after_str = future_dt.strftime("%b %d %H:%M:%S %Y GMT")

    fake_cert = {
        "issuer": (
            (("countryName", "US"),),
            (("organizationName", "Let's Encrypt"),),
            (("commonName", "R3"),),
        ),
        "subject": (
            (("commonName", "example.com"),),
            (("organizationalUnitName", "Security"),),
        ),
        "subjectAltName": (
            ("DNS", "example.com"),
            ("DNS", "www.example.com"),
            ("DNS", "example.com"),
        ),
        "notAfter": not_after_str,
    }

    raw_sock = _FakeRawSocket()
    tls_sock = _FakeTLSSocket(fake_cert, "TLSv1.3")
    seen_calls: dict = {}

    def _fake_create_connection(address, timeout=None):
        seen_calls["address"] = address
        seen_calls["connect_timeout"] = timeout
        return raw_sock

    class _FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            seen_calls["wrapped_sock"] = sock
            seen_calls["server_hostname"] = server_hostname
            return tls_sock

    monkeypatch.setattr(tls_checker, "resolve_target_address", lambda host, *, allow_public=False: "127.0.0.1")
    monkeypatch.setattr(socket, "create_connection", _fake_create_connection)
    monkeypatch.setattr(ssl, "create_default_context", lambda: _FakeContext())

    result = check_tls("Example.COM.", port=8443, timeout=2.5)

    assert seen_calls["address"] == ("127.0.0.1", 8443)
    assert seen_calls["connect_timeout"] == 2.5
    assert seen_calls["server_hostname"] == "example.com"
    assert raw_sock.timeout_set == 2.5
    assert raw_sock.closed is True
    assert tls_sock.closed is True

    assert result["hostname"] == "example.com"
    assert result["port"] == 8443
    assert result["valid"] is True
    assert result["issuer"] == {
        "countryName": "US",
        "organizationName": "Let's Encrypt",
        "commonName": "R3",
    }
    assert result["subject"] == {
        "commonName": "example.com",
        "organizationalUnitName": "Security",
    }
    assert result["san"] == ["example.com", "www.example.com"]
    assert result["expires_at"] == future_dt.isoformat()
    assert result["days_until_expiry"] == 30
    assert result["tls_version"] == "TLSv1.3"
    assert result["error"] is None
    assert isinstance(result["response_time_ms"], float)
    json.dumps(result)


def test_check_tls_handles_certificate_verification_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Certificate verification errors return valid=False and a descriptive error."""
    raw_sock = _FakeRawSocket()
    monkeypatch.setattr(tls_checker, "resolve_target_address", lambda host, *, allow_public=False: "127.0.0.1")
    monkeypatch.setattr(socket, "create_connection", lambda address, timeout=None: raw_sock)

    err = ssl.SSLCertVerificationError(1, "certificate has expired")
    err.verify_message = "certificate has expired"

    class _FailingContext:
        def wrap_socket(self, sock, server_hostname=None):
            raise err

    monkeypatch.setattr(ssl, "create_default_context", lambda: _FailingContext())

    result = check_tls("expired.example")

    assert raw_sock.closed is True
    assert result["valid"] is False
    assert result["issuer"] is None
    assert result["subject"] is None
    assert result["san"] == []
    assert result["expires_at"] is None
    assert result["days_until_expiry"] is None
    assert result["tls_version"] is None
    assert "certificate verification failed" in result["error"].lower()
    assert "expired" in result["error"].lower()
    json.dumps(result)


def test_check_tls_handles_timeout_dns_and_connection_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeouts, SSL errors, DNS errors, and connection errors are handled cleanly."""
    monkeypatch.setattr(tls_checker, "resolve_target_address", lambda host, *, allow_public=False: "127.0.0.1")

    def _raise_timeout(address, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "create_connection", _raise_timeout)
    timeout_res = check_tls("slow.example", timeout=1.5)
    assert timeout_res["valid"] is False
    assert "timed out" in timeout_res["error"]

    def _raise_gaierror(host, *, allow_public=False):
        raise ValueError("Target hostname could not be resolved.") from socket.gaierror(
            "Name or service not known"
        )

    monkeypatch.setattr(tls_checker, "resolve_target_address", _raise_gaierror)
    dns_res = check_tls("missing.example")
    assert dns_res["valid"] is False
    assert "DNS resolution failed" in dns_res["error"]

    monkeypatch.setattr(tls_checker, "resolve_target_address", lambda host, *, allow_public=False: "127.0.0.1")

    def _raise_refused(address, timeout=None):
        raise ConnectionRefusedError("Connection refused")

    monkeypatch.setattr(socket, "create_connection", _raise_refused)
    conn_res = check_tls("closed.example")
    assert conn_res["valid"] is False
    assert "TLS connection failed" in conn_res["error"]

    raw_sock = _FakeRawSocket()
    monkeypatch.setattr(tls_checker, "resolve_target_address", lambda host, *, allow_public=False: "127.0.0.1")
    monkeypatch.setattr(socket, "create_connection", lambda address, timeout=None: raw_sock)

    class _SSLErrorContext:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLError("WRONG_VERSION_NUMBER")

    monkeypatch.setattr(ssl, "create_default_context", lambda: _SSLErrorContext())
    ssl_res = check_tls("plainhttp.example")
    assert ssl_res["valid"] is False
    assert "TLS handshake failed" in ssl_res["error"]


@pytest.mark.parametrize("bad_host", ["", "   ", "https://example.com", "bad host.com", "127.0.0.1:443", 123])
def test_check_tls_rejects_invalid_hostname(bad_host) -> None:
    """Invalid hostnames raise ValueError."""
    with pytest.raises(ValueError):
        check_tls(bad_host)


@pytest.mark.parametrize("bad_port", [0, -1, 65536, "443", True])
def test_check_tls_rejects_invalid_port(bad_port) -> None:
    """Invalid ports raise ValueError."""
    with pytest.raises(ValueError):
        check_tls("example.com", port=bad_port)


@pytest.mark.parametrize("bad_timeout", [0, -1.0, 10.0, float("nan"), True, "5.0"])
def test_check_tls_rejects_invalid_timeout(bad_timeout) -> None:
    """Invalid timeouts raise ValueError."""
    with pytest.raises(ValueError):
        check_tls("example.com", timeout=bad_timeout)


def test_check_tls_rejects_unapproved_public_target() -> None:
    """Public targets raise PublicTargetNotAllowed when allow_public is False."""
    with pytest.raises(PublicTargetNotAllowed):
        check_tls("93.184.216.34", port=443)


def test_check_tls_pins_approved_public_ip_and_preserves_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Approved public hostnames connect to the resolved IP with original SNI."""
    seen: dict = {}
    raw_sock = _FakeRawSocket()
    tls_sock = _FakeTLSSocket({}, "TLSv1.3")

    def _fake_getaddrinfo(host, port, type=0, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    def _fake_create_connection(address, timeout=None):
        seen["address"] = address
        return raw_sock

    class _FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            seen["server_hostname"] = server_hostname
            return tls_sock

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", _fake_create_connection)
    monkeypatch.setattr(ssl, "create_default_context", lambda: _FakeContext())

    result = check_tls("Example.com", port=443, allow_public=True)

    assert result["valid"] is True
    assert seen["address"] == ("93.184.216.34", 443)
    assert seen["server_hostname"] == "example.com"


def test_check_tls_rejects_disallowed_port_on_public_target() -> None:
    """Approved public targets cannot be TLS-checked on non-public ports."""
    with pytest.raises(ValueError, match="limited to TCP ports"):
        check_tls("93.184.216.34", port=8443, allow_public=True)
