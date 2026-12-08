"""Tests for authorized public-target behavior in the TCP port scanner."""

from __future__ import annotations

import pytest

from backend.engine import port_scanner


def test_public_target_requires_explicit_authorization() -> None:
    with pytest.raises(port_scanner.PublicTargetNotAllowed):
        port_scanner.scan_ports("93.184.216.34", [443])


def test_authorized_public_scan_accepts_limited_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        port_scanner,
        "_probe_address",
        lambda family, ip_str, port, timeout: ("open", 1.0, None),
    )

    result = port_scanner.scan_ports(
        "93.184.216.34",
        [443],
        timeout=0.1,
        max_workers=1,
        allow_public=True,
    )

    assert result["summary"]["open"] == 1
    assert result["ports"][0]["port"] == 443


def test_authorized_public_scan_rejects_unapproved_ports() -> None:
    with pytest.raises(ValueError, match="limited to TCP ports"):
        port_scanner.scan_ports(
            "93.184.216.34",
            [8443],
            timeout=0.1,
            max_workers=1,
            allow_public=True,
        )


def test_public_hostname_cannot_mix_public_and_private_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        port_scanner.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (
                port_scanner.socket.AF_INET,
                port_scanner.socket.SOCK_STREAM,
                6,
                "",
                ("93.184.216.34", 0),
            ),
            (
                port_scanner.socket.AF_INET,
                port_scanner.socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 0),
            ),
        ],
    )

    with pytest.raises(ValueError, match="exclusively to public IP addresses"):
        port_scanner.scan_ports(
            "example.com",
            [443],
            timeout=0.1,
            max_workers=1,
            allow_public=True,
        )


def test_target_resolution_fails_closed_when_dns_lookup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_resolution(*args, **kwargs):
        raise port_scanner.socket.gaierror("name resolution failed")

    monkeypatch.setattr(port_scanner.socket, "getaddrinfo", fail_resolution)

    with pytest.raises(ValueError, match="could not be resolved"):
        port_scanner.resolve_target_address("example.com", allow_public=True)
