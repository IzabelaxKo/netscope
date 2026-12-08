"""Unit tests for backend/engine/discovery.py using mocked ARP/network responses."""

from __future__ import annotations

import json
from pathlib import Path
import socket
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

    def _fake_gethostbyaddr(ip: str):
        if ip == "192.168.1.1":
            return ("router.lan.", [], [ip])
        raise socket.herror("Unknown host")

    monkeypatch.setattr(discovery, "srp", _fake_srp)
    monkeypatch.setattr(socket, "gethostbyaddr", _fake_gethostbyaddr)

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
