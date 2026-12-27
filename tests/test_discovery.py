"""Unit tests for backend/engine/discovery.py using mocked ARP/network responses."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
from scapy.error import Scapy_Exception
from scapy.layers.l2 import ARP

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from engine import discovery  # noqa: E402
from engine.discovery import discover_hosts  # noqa: E402


def test_discover_hosts_returns_sorted_devices_and_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """discover_hosts returns IP, MAC, optional hostname, summary, and duration."""
    captured: dict = {}

    def _fake_srp(packet, timeout=None, verbose=None):
        captured["targets"] = [pkt[ARP].pdst for pkt in packet]
        captured["timeout"] = timeout
        answered = [
            (None, SimpleNamespace(psrc="192.168.1.20", hwsrc="AA:BB:CC:DD:EE:02")),
            (None, SimpleNamespace(psrc="192.168.1.1", hwsrc="AA:BB:CC:DD:EE:01")),
            # Duplicate reply for same IP should be deduplicated
            (None, SimpleNamespace(psrc="192.168.1.1", hwsrc="AA:BB:CC:DD:EE:99")),
            # Out-of-subnet and broadcast replies must be ignored
            (None, SimpleNamespace(psrc="10.0.0.5", hwsrc="11:22:33:44:55:66")),
            (None, SimpleNamespace(psrc="192.168.1.255", hwsrc="ff:ff:ff:ff:ff:ff")),
        ]
        return answered, []

    def _fake_lookup_ptr(ip: str, timeout: float = 3.0):
        assert 0.1 <= timeout <= 1.0
        if ip == "192.168.1.1":
            return {"hostnames": ["router.lan."], "error": None}
        return {"hostnames": [], "error": "DNS query timed out"}

    monkeypatch.setattr(discovery, "srp", _fake_srp)
    monkeypatch.setattr(discovery, "lookup_ptr", _fake_lookup_ptr)

    result = discover_hosts("192.168.1.5/24", timeout=1.5)

    assert captured["timeout"] == 1.5
    assert len(captured["targets"]) == 254
    assert "192.168.1.0" not in captured["targets"]
    assert "192.168.1.255" not in captured["targets"]
    assert captured["targets"][0] == "192.168.1.1"
    assert captured["targets"][-1] == "192.168.1.254"

    assert result["network"] == "192.168.1.0/24"
    assert result["error"] is None
    assert result["summary"] == {"discovered": 2, "scanned_hosts": 254}
    assert isinstance(result["total_duration_ms"], float)
    assert result["hosts"] == [
        {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "hostname": "router.lan"},
        {"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:02", "hostname": None},
    ]
    json.dumps(result)


def test_discover_hosts_handles_empty_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """No ARP replies yields an empty hosts list with no error."""
    monkeypatch.setattr(discovery, "srp", lambda packet, timeout=None, verbose=None: ([], []))

    result = discover_hosts("10.0.0.0/29")

    assert result["network"] == "10.0.0.0/29"
    assert result["hosts"] == []
    assert result["summary"] == {"discovered": 0, "scanned_hosts": 6}
    assert result["error"] is None
    json.dumps(result)


@pytest.mark.parametrize(
    ("exc", "expected_fragment"),
    [
        (PermissionError("Operation not permitted"), "permission denied"),
        (TimeoutError("timed out"), "timed out"),
        (Scapy_Exception("No libpcap provider available"), "arp discovery failed"),
        (OSError("Network is down"), "arp discovery failed"),
    ],
)
def test_discover_hosts_handles_permission_timeout_and_network_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
    expected_fragment: str,
) -> None:
    """Permission, timeout, Scapy, and OS network errors return clean error results."""

    def _failing_srp(packet, timeout=None, verbose=None):
        raise exc

    monkeypatch.setattr(discovery, "srp", _failing_srp)

    result = discover_hosts("172.16.10.0/28", timeout=2.0)

    assert result["hosts"] == []
    assert result["summary"] == {"discovered": 0, "scanned_hosts": 14}
    assert result["error"] is not None
    assert expected_fragment in result["error"].lower()
    json.dumps(result)


@pytest.mark.parametrize(
    "bad_network",
    [
        "",
        "   ",
        "192.168.1.1",
        "192.168.1.0/33",
        "192.168.1.0 /24",
        "fe80::/64",
        "8.8.8.0/24",
        "169.254.1.0/24",
        "192.168.0.0/15",
        "10.0.0.0/8",
        "172.16.0.0/16",
        "192.168.0.0/21",
        123,
    ],
)
def test_discover_hosts_rejects_invalid_or_excessive_networks(bad_network) -> None:
    """Invalid, non-local, IPv6, or overly large subnets raise ValueError."""
    with pytest.raises(ValueError):
        discover_hosts(bad_network)


@pytest.mark.parametrize("bad_timeout", [0, -1.0, 10.0, float("nan"), True, "2.0"])
def test_discover_hosts_rejects_invalid_timeouts(bad_timeout) -> None:
    """Invalid timeouts raise ValueError."""
    with pytest.raises(ValueError):
        discover_hosts("192.168.1.0/24", timeout=bad_timeout)


def test_discover_hosts_forwards_iface_and_rejects_invalid_iface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Optional iface is validated and forwarded to Scapy srp."""
    captured: dict = {}

    def _fake_srp(packet, timeout=None, verbose=None, iface=None):
        captured["iface"] = iface
        return [], []

    monkeypatch.setattr(discovery, "srp", _fake_srp)

    discover_hosts("192.168.1.0/29", iface="eth0")
    assert captured["iface"] == "eth0"

    with pytest.raises(ValueError):
        discover_hosts("192.168.1.0/29", iface="   ")
    with pytest.raises(ValueError):
        discover_hosts("192.168.1.0/29", iface="bad iface")


def test_discover_page_hosts_resolves_domain_cnames_subdomains_and_ptr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """discover_page_hosts returns unique-IP entries with combined DNS/PTR hostnames."""

    def _fake_query(hostname: str, deadline: float, default_timeout: float, *, include_cname: bool = False):
        if hostname == "example.com":
            assert include_cname is True
            return ["93.184.216.34"], ["alias.example.net"], None, False
        if hostname == "alias.example.net":
            return ["93.184.216.34"], [], None, False
        if hostname == "www.example.com":
            return ["93.184.216.34"], [], None, False
        if hostname == "api.example.com":
            return ["198.51.100.10"], [], None, False
        return [], [], None, False

    def _fake_ptr(ip: str, timeout: float = 1.0):
        if ip == "198.51.100.10":
            return "api-edge.example.net"
        return None

    monkeypatch.setattr(discovery, "_query_host_addresses", _fake_query)
    monkeypatch.setattr(discovery, "_resolve_hostname", _fake_ptr)

    result = discovery.discover_page_hosts("https://Example.COM/status", timeout=2.0)

    assert result["network"] == "example.com"
    assert result["error"] is None
    assert result["summary"]["discovered"] == 2
    assert result["summary"]["scanned_hosts"] == 1 + len(discovery.COMMON_SUBDOMAINS)
    assert result["hosts"] == [
        {
            "ip": "93.184.216.34",
            "mac": None,
            "hostname": "example.com, alias.example.net, www.example.com",
        },
        {
            "ip": "198.51.100.10",
            "mac": None,
            "hostname": "api.example.com, api-edge.example.net",
        },
    ]
    json.dumps(result)


def test_discover_page_hosts_handles_ip_nxdomain_and_invalid_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single IPs use PTR; NXDOMAIN returns error; invalid inputs raise ValueError."""
    monkeypatch.setattr(discovery, "_resolve_hostname", lambda ip, timeout=1.0: "host.example.com")
    ip_res = discovery.discover_page_hosts("93.184.216.34", timeout=1.0)
    assert ip_res["network"] == "93.184.216.34"
    assert ip_res["hosts"] == [{"ip": "93.184.216.34", "mac": None, "hostname": "host.example.com"}]
    assert ip_res["summary"] == {"discovered": 1, "scanned_hosts": 1}
    assert ip_res["error"] is None

    monkeypatch.setattr(
        discovery,
        "_query_host_addresses",
        lambda hostname, deadline, default_timeout, *, include_cname=False: ([], [], None, True),
    )
    nx_res = discovery.discover_page_hosts("missing.example.invalid", timeout=1.0)
    assert nx_res["hosts"] == []
    assert "NXDOMAIN" in nx_res["error"]

    for bad_target in ("", "   ", "ftp://example.com", "bad host.com", 123):
        with pytest.raises(ValueError):
            discovery.discover_page_hosts(bad_target)
