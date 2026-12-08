"""Focused unit tests for backend/engine/http_checker.py using mocked HTTP and DNS."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from engine.http_checker import MAX_REDIRECTS, SSRFError, check_http  # noqa: E402


class _TrackingStream(httpx.SyncByteStream):
    """Stream that tracks whether close() was called and fails if body is read."""

    def __init__(self, tracker: list[bool]) -> None:
        self._tracker = tracker

    def __iter__(self):
        raise AssertionError("Stream body must not be downloaded.")
        yield b""  # pragma: no cover

    def close(self) -> None:
        self._tracker.append(True)


def _mock_dns(monkeypatch: pytest.MonkeyPatch, mapping: dict[str, list[str]]) -> None:
    """Patch socket.getaddrinfo with a deterministic hostname -> IP list mapping."""

    def _fake_getaddrinfo(host, port, type=0, *args, **kwargs):
        if host not in mapping:
            raise socket.gaierror(f"Name or service not known: {host}")
        entries = []
        for ip in mapping[host]:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port or 0, 0, 0) if family == socket.AF_INET6 else (ip, port or 0)
            entries.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return entries

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


def _mock_httpx_client(monkeypatch: pytest.MonkeyPatch, handler):
    """Patch httpx.Client to inject MockTransport while asserting security flags."""
    captured_requests: list[httpx.Request] = []
    client_kwargs_seen: list[dict] = []
    real_client = httpx.Client

    def _wrapped_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return handler(request)

    class _PatchedClient(real_client):
        def __init__(self, **kwargs) -> None:
            client_kwargs_seen.append(kwargs)
            assert kwargs.get("trust_env") is False
            assert kwargs.get("verify") is True
            assert kwargs.get("follow_redirects") is False
            kwargs["transport"] = httpx.MockTransport(_wrapped_handler)
            super().__init__(**kwargs)

    monkeypatch.setattr(httpx, "Client", _PatchedClient)
    return captured_requests, client_kwargs_seen


def test_check_http_pins_ip_preserves_sni_host_and_closes_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HTTPS requests connect to the resolved IP with Host/SNI preserved and close stream."""
    _mock_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    stream_closed: list[bool] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8", "X-Test": "ok"},
            stream=_TrackingStream(stream_closed),
        )

    requests_seen, _ = _mock_httpx_client(monkeypatch, _handler)
    result = check_http("https://example.com/status?x=1", timeout=2.5)

    assert len(requests_seen) == 1
    req = requests_seen[0]
    assert req.url.host == "93.184.216.34"
    assert req.url.raw_path == b"/status?x=1"
    assert req.headers["host"] == "example.com"
    assert req.extensions.get("sni_hostname") == "example.com"
    assert stream_closed == [True]

    assert result["url"] == "https://example.com/status?x=1"
    assert result["final_url"] == "https://example.com/status?x=1"
    assert result["status_code"] == 200
    assert result["content_type"] == "text/html; charset=utf-8"
    assert result["headers"]["x-test"] == "ok"
    assert result["redirects"] == []
    assert result["error"] is None
    assert isinstance(result["response_time_ms"], float)
    json.dumps(result)


def test_check_http_follows_redirects_up_to_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """check_http follows up to MAX_REDIRECTS hops across relative and absolute URLs."""
    _mock_dns(
        monkeypatch,
        {
            "start.example": ["93.184.216.34"],
            "cdn.example": ["8.8.8.8"],
        },
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        host = request.headers.get("host")
        if host == "start.example" and request.url.path == "/":
            return httpx.Response(301, headers={"Location": "/step1"})
        if host == "start.example" and request.url.path == "/step1":
            return httpx.Response(302, headers={"Location": "https://cdn.example/final"})
        if host == "cdn.example" and request.url.path == "/final":
            return httpx.Response(200, headers={"Content-Type": "application/json"})
        return httpx.Response(404)

    requests_seen, _ = _mock_httpx_client(monkeypatch, _handler)
    result = check_http("http://start.example")

    assert result["status_code"] == 200
    assert result["final_url"] == "https://cdn.example/final"
    assert result["content_type"] == "application/json"
    assert result["error"] is None
    assert len(result["redirects"]) == 2
    assert result["redirects"][0]["status_code"] == 301
    assert result["redirects"][1]["location"] == "https://cdn.example/final"
    assert [r.url.host for r in requests_seen] == ["93.184.216.34", "93.184.216.34", "8.8.8.8"]
    assert requests_seen[2].extensions.get("sni_hostname") == "cdn.example"


def test_check_http_enforces_max_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exceeding MAX_REDIRECTS (5) stops and reports a redirect limit error."""
    _mock_dns(monkeypatch, {"loop.example": ["93.184.216.34"]})
    hop_counter = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop_counter
        hop_counter += 1
        return httpx.Response(302, headers={"Location": f"/hop-{hop_counter}"})

    _mock_httpx_client(monkeypatch, _handler)
    result = check_http("https://loop.example/")

    assert len(result["redirects"]) == MAX_REDIRECTS
    assert result["error"] is not None
    assert "redirect" in result["error"].lower()
    json.dumps(result)


def test_check_http_handles_timeout_connection_and_dns_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeouts, connection errors, and DNS failures return structured error results."""
    _mock_dns(monkeypatch, {"slow.example": ["93.184.216.34"], "down.example": ["93.184.216.34"]})

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("host") == "slow.example":
            raise httpx.ReadTimeout("timed out", request=request)
        raise httpx.ConnectError("connection refused", request=request)

    _mock_httpx_client(monkeypatch, _handler)

    timeout_res = check_http("https://slow.example/", timeout=1.2)
    assert timeout_res["status_code"] is None
    assert "timed out" in timeout_res["error"]

    conn_res = check_http("https://down.example/")
    assert conn_res["status_code"] is None
    assert "HTTP request failed" in conn_res["error"]

    dns_res = check_http("https://missing.example/")
    assert dns_res["status_code"] is None
    assert "DNS resolution failed" in dns_res["error"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "https://example.com:99999/",
        "https://bad host.com/",
        "http:///no-host",
        123,
    ],
)
def test_check_http_rejects_invalid_urls(bad_url) -> None:
    """Invalid URLs and non-HTTP/HTTPS schemes raise ValueError."""
    with pytest.raises(ValueError):
        check_http(bad_url)


@pytest.mark.parametrize("bad_timeout", [0, -1.0, 10.0, float("nan"), True, "3.0"])
def test_check_http_rejects_invalid_timeouts(bad_timeout) -> None:
    """Invalid timeouts raise ValueError."""
    with pytest.raises(ValueError):
        check_http("https://example.com", timeout=bad_timeout)


@pytest.mark.parametrize(
    "unsafe_ip_url",
    [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://172.16.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
    ],
)
def test_check_http_blocks_unsafe_ip_literals(
    monkeypatch: pytest.MonkeyPatch, unsafe_ip_url: str
) -> None:
    """Direct unsafe IP literals are blocked before any HTTP request is made."""

    def _fail_if_called(request: httpx.Request):
        raise AssertionError("HTTP transport should not be called for blocked IPs.")

    _mock_httpx_client(monkeypatch, _fail_if_called)
    with pytest.raises(SSRFError):
        check_http(unsafe_ip_url)


def test_check_http_blocks_unsafe_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hostnames resolving to any unsafe IP (even alongside a public IP) are blocked."""
    _mock_dns(monkeypatch, {"rebind.example": ["93.184.216.34", "10.0.0.2"]})

    def _fail_if_called(request: httpx.Request):
        raise AssertionError("HTTP transport should not be called when DNS includes unsafe IPs.")

    _mock_httpx_client(monkeypatch, _fail_if_called)
    with pytest.raises(SSRFError):
        check_http("https://rebind.example/")


@pytest.mark.parametrize(
    "redirect_target",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://internal.example/admin",
        "file:///etc/passwd",
    ],
)
def test_check_http_blocks_ssrf_redirects(
    monkeypatch: pytest.MonkeyPatch, redirect_target: str
) -> None:
    """Redirects to unsafe IPs, internal DNS names, or non-HTTP schemes are blocked."""
    _mock_dns(
        monkeypatch,
        {
            "public.example": ["93.184.216.34"],
            "internal.example": ["192.168.10.10"],
        },
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("host") == "public.example":
            return httpx.Response(302, headers={"Location": redirect_target})
        raise AssertionError("HTTP transport must never follow redirect to blocked target.")

    _mock_httpx_client(monkeypatch, _handler)
    with pytest.raises(SSRFError):
        check_http("https://public.example/")
