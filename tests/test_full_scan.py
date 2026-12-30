"""Tests for backend/engine/full_scan.py and POST /assets/<id>/full_scan."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import secrets
import sys

import flask_sqlalchemy
import jwt
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
_API_DIR = _BACKEND_DIR / "api"
for path in (_BACKEND_DIR, _API_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from engine import full_scan  # noqa: E402
from engine.full_scan import run_full_scan  # noqa: E402

_ORIG_INIT_APP = flask_sqlalchemy.SQLAlchemy.init_app


def _in_memory_init_app(self, app, *args, **kwargs):
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["TESTING"] = True
    return _ORIG_INIT_APP(self, app, *args, **kwargs)


flask_sqlalchemy.SQLAlchemy.init_app = _in_memory_init_app
os.environ.setdefault("SECRET_KEY", "test-secret-key-at-least-32-bytes-long")
try:
    import config  # noqa: E402
finally:
    flask_sqlalchemy.SQLAlchemy.init_app = _ORIG_INIT_APP

import models  # noqa: E402
import endpoints.diagnostics_endpoints  # noqa: E402, F401
import endpoints.schedule_endpoints as schedule_endpoints  # noqa: E402
from security_controls import rate_limiter  # noqa: E402


def _make_token(user: models.User) -> str:
    return jwt.encode(
        {
            "user_id": user.id,
            "email": user.email,
            "role": user.role,
            "jti": secrets.token_urlsafe(16),
            "iat": datetime.datetime.now(datetime.UTC),
            "exp": datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1),
        },
        config.app.config["SECRET_KEY"],
        algorithm="HS256",
    )


def test_run_full_scan_domain_combines_all_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    """run_full_scan orchestrates host, port, DNS, PTR, HTTP, TLS, and discovery."""
    monkeypatch.setattr(
        full_scan,
        "_run_host_check",
        lambda host, probe_ports, timeout, *, allow_public=False: {
            "target": host,
            "online": True,
            "status": "Online",
            "probe_ports": probe_ports,
            "timeout": timeout,
            "response_time_ms": 4.2,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "scan_ports",
        lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("Private IPs only")),
    )
    monkeypatch.setattr(
        full_scan,
        "lookup_dns",
        lambda domain, timeout=3.0: {
            "domain": domain,
            "records": {"A": [{"value": "93.184.216.34", "ttl": 300}]},
            "errors": {},
            "error": None,
            "duration_ms": 5.0,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "lookup_ptr",
        lambda ip, timeout=3.0: {
            "ip": ip,
            "reverse_name": "34.216.184.93.in-addr.arpa",
            "hostnames": ["example.com"],
            "records": [{"value": "example.com", "ttl": 300}],
            "error": None,
            "duration_ms": 2.0,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "check_http",
        lambda url, timeout=5.0: {
            "url": url,
            "final_url": url,
            "status_code": 200,
            "response_time_ms": 15.0,
            "headers": {"content-type": "text/html"},
            "content_type": "text/html",
            "redirects": [],
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "check_tls",
        lambda hostname, port=443, timeout=5.0, *, allow_public=False: {
            "hostname": hostname,
            "port": port,
            "valid": True,
            "issuer": {"commonName": "R3"},
            "subject": {"commonName": hostname},
            "san": [hostname],
            "expires_at": "2027-01-01T00:00:00+00:00",
            "days_until_expiry": 30,
            "tls_version": "TLSv1.3",
            "response_time_ms": 10.0,
            "error": None,
        },
    )
    result = run_full_scan("https://example.com", timeout=2.0)

    assert result["target"] == "example.com"
    assert result["error"] is None
    assert result["summary"] == {
        "total_modules": 6,
        "completed": 5,
        "failed": 0,
        "skipped": 1,
    }
    assert result["modules"]["port_scan"]["skipped"] is True
    assert result["modules"]["ptr_lookup"]["hostnames"] == ["example.com"]
    assert "host_discovery" not in result["modules"]
    json.dumps(result)


def test_run_full_scan_rejects_cidr_and_network_argument() -> None:
    """Full page scan rejects CIDR subnet targets and local network overrides."""
    with pytest.raises(ValueError, match="CIDR subnets"):
        run_full_scan("192.168.1.0/24")
    with pytest.raises(TypeError):
        run_full_scan("example.com", network="192.168.1.0/24")  # type: ignore[call-arg]


def test_run_full_scan_supports_selected_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    """A custom module list excludes unselected diagnostics."""
    monkeypatch.setattr(
        full_scan,
        "_run_host_check",
        lambda host, probe_ports, timeout, *, allow_public=False: {
            "target": host,
            "online": True,
            "status": "Online",
            "probe_ports": probe_ports,
            "timeout": timeout,
            "response_time_ms": 1.0,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "check_tls",
        lambda hostname, port=443, timeout=5.0, *, allow_public=False: {
            "hostname": hostname,
            "port": port,
            "valid": True,
            "issuer": {},
            "subject": {},
            "san": [],
            "expires_at": None,
            "days_until_expiry": None,
            "tls_version": "TLSv1.3",
            "response_time_ms": 1.0,
            "error": None,
        },
    )

    result = run_full_scan("127.0.0.1", modules=["host_check", "tls_check"])

    assert set(result["modules"]) == {"host_check", "tls_check"}
    assert result["summary"]["total_modules"] == 2


def test_run_full_scan_validates_inputs() -> None:
    """Invalid target, ports, or timeout raise ValueError."""
    with pytest.raises(ValueError):
        run_full_scan("")
    with pytest.raises(ValueError):
        run_full_scan("example.com", ports=[0])
    with pytest.raises(ValueError):
        run_full_scan("example.com", timeout=10.0)


def test_run_full_scan_forwards_allow_public_and_validates_tls_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_full_scan forwards allow_public=True to host_check and port_scan and guards tls_port."""
    seen: dict[str, object] = {}

    def _fake_resolve(target: str, *, allow_public: bool = False) -> str:
        seen["resolve_target"] = target
        seen["resolve_allow_public"] = allow_public
        return target

    class _FakeHostChecker:
        def __init__(self, ports) -> None:
            self.ports = ports

        def check_host_availability(self, target: str, timeout: float = 2.0):
            seen["host_check_target"] = target
            return True, 0.01

    def _fake_scan_ports(target, ports, timeout, max_workers, *, allow_public=False):
        seen["scan_ports_allow_public"] = allow_public
        return {
            "target": target,
            "resolved_ip": target,
            "ports": [],
            "summary": {"total": len(ports), "open": 0, "closed": 0, "unknown": 0},
            "total_duration_ms": 0.1,
            "error": None,
        }

    monkeypatch.setattr(full_scan, "resolve_target_address", _fake_resolve)
    monkeypatch.setattr(full_scan, "HostChecker", _FakeHostChecker)
    monkeypatch.setattr(full_scan, "scan_ports", _fake_scan_ports)
    monkeypatch.setattr(
        full_scan,
        "lookup_ptr",
        lambda ip, timeout=3.0: {
            "ip": ip,
            "reverse_name": "34.216.184.93.in-addr.arpa",
            "hostnames": [],
            "records": [],
            "error": None,
            "duration_ms": 1.0,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "check_http",
        lambda url, timeout=5.0: {
            "url": url,
            "final_url": url,
            "status_code": 200,
            "response_time_ms": 5.0,
            "headers": {},
            "content_type": None,
            "redirects": [],
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "check_tls",
        lambda hostname, port=443, timeout=5.0, *, allow_public=False: {
            "hostname": hostname,
            "port": port,
            "valid": True,
            "issuer": {},
            "subject": {},
            "san": [],
            "expires_at": None,
            "days_until_expiry": None,
            "tls_version": "TLSv1.3",
            "response_time_ms": 5.0,
            "error": None,
        },
    )

    result = run_full_scan("93.184.216.34", ports=[80, 443], tls_port=443, allow_public=True)

    assert seen["resolve_target"] == "93.184.216.34"
    assert seen["resolve_allow_public"] is True
    assert seen["host_check_target"] == "93.184.216.34"
    assert seen["scan_ports_allow_public"] is True
    assert result["modules"]["port_scan"]["error"] is None
    assert result["modules"]["host_check"]["online"] is True

    with pytest.raises(ValueError, match="limited to TCP ports"):
        run_full_scan("93.184.216.34", ports=[443], tls_port=8443, allow_public=True)


def test_run_full_scan_brackets_ipv6_default_http_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IPv6 literal targets build bracketed https://[ipv6]/ URLs and skip SSRF errors."""
    seen: dict[str, str] = {}

    monkeypatch.setattr(
        full_scan,
        "_run_host_check",
        lambda host, probe_ports, timeout, *, allow_public=False: {
            "target": host,
            "online": False,
            "status": "Offline",
            "probe_ports": probe_ports,
            "timeout": timeout,
            "response_time_ms": 0.1,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "scan_ports",
        lambda target, ports, timeout, max_workers, *, allow_public=False: {
            "target": target,
            "resolved_ip": target,
            "ports": [],
            "summary": {"total": len(ports), "open": 0, "closed": 0, "unknown": 0},
            "total_duration_ms": 0.1,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "lookup_ptr",
        lambda ip, timeout=3.0: {
            "ip": ip,
            "reverse_name": "",
            "hostnames": [],
            "records": [],
            "error": None,
            "duration_ms": 0.1,
        },
    )

    def _fake_http(url: str, timeout: float = 5.0):
        seen["url"] = url
        raise full_scan.SSRFError(f"Blocked unsafe IP address: {url}")

    monkeypatch.setattr(full_scan, "check_http", _fake_http)
    monkeypatch.setattr(
        full_scan,
        "check_tls",
        lambda hostname, port=443, timeout=5.0, *, allow_public=False: {
            "hostname": hostname,
            "port": port,
            "valid": False,
            "issuer": None,
            "subject": None,
            "san": [],
            "expires_at": None,
            "days_until_expiry": None,
            "tls_version": None,
            "response_time_ms": 0.1,
            "error": "TLS connection failed",
        },
    )

    result = run_full_scan("::1")

    assert seen["url"] == "https://[::1]/"
    assert result["modules"]["http_check"]["skipped"] is True


def test_run_full_scan_rejects_malformed_explicit_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed explicit url arguments raise ValueError instead of skipping."""
    with pytest.raises(ValueError, match="non-empty"):
        run_full_scan("127.0.0.1", url="   ")

    monkeypatch.setattr(
        full_scan,
        "_run_host_check",
        lambda host, probe_ports, timeout, *, allow_public=False: {
            "target": host,
            "online": True,
            "status": "Online",
            "probe_ports": probe_ports,
            "timeout": timeout,
            "response_time_ms": 0.1,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "scan_ports",
        lambda target, ports, timeout, max_workers, *, allow_public=False: {
            "target": target,
            "resolved_ip": target,
            "ports": [],
            "summary": {"total": len(ports), "open": 0, "closed": 0, "unknown": 0},
            "total_duration_ms": 0.1,
            "error": None,
        },
    )
    monkeypatch.setattr(
        full_scan,
        "lookup_ptr",
        lambda ip, timeout=3.0: {
            "ip": ip,
            "reverse_name": "",
            "hostnames": [],
            "records": [],
            "error": None,
            "duration_ms": 0.1,
        },
    )

    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        run_full_scan("127.0.0.1", url="ftp://example.com/file")


def test_engine_package_exports_and_get_ip_range_limit() -> None:
    """engine package exports core functions and get_ip_range rejects oversized subnets."""
    import engine
    from engine.others import get_ip_range

    for name in (
        "HostChecker",
        "check_http",
        "check_tls",
        "discover_hosts",
        "lookup_dns",
        "lookup_ptr",
        "run_full_scan",
        "scan_ports",
    ):
        assert hasattr(engine, name)

    assert len(get_ip_range("192.168.1.0", 24)) == 254
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        get_ip_range("10.0.0.0", 8)


def test_full_scan_endpoint_persists_scan_run_and_enforces_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /assets/<id>/full_scan runs full scan, enforces auth, and stores ScanRun."""
    rate_limiter.reset()
    monkeypatch.setattr(
        endpoints.diagnostics_endpoints,
        "run_full_scan",
        lambda target, **kwargs: {
            "target": target,
            "modules": {
                "host_check": {"online": True, "status": "Online", "error": None},
            },
            "summary": {"total_modules": 1, "completed": 1, "failed": 0, "skipped": 0},
            "total_duration_ms": 8.5,
            "error": None,
        },
    )

    with config.app.app_context():
        config.db.drop_all()
        config.db.create_all()

        user = models.User(email="u@example.com", passw_hash="hash", role="user")
        config.db.session.add(user)
        config.db.session.commit()

        scannable_asset = models.Asset(
            user_id=user.id,
            name="Test Host",
            target="127.0.0.1",
            asset_type="server",
        )
        private_asset = models.Asset(
            user_id=user.id,
            name="Private Host",
            target="127.0.0.1",
            asset_type="private_page",
        )
        config.db.session.add_all([scannable_asset, private_asset])
        config.db.session.commit()

        token = _make_token(user)
        client = config.app.test_client()
        headers = {"Authorization": f"Bearer {token}"}

        forbidden = client.post(f"/assets/{private_asset.id}/full_scan", headers=headers, json={})
        assert forbidden.status_code == 403

        ok = client.post(
            f"/assets/{scannable_asset.id}/full_scan",
            headers=headers,
            json={"ports": [80, 443], "timeout": 2.0},
        )
        assert ok.status_code == 200
        payload = ok.get_json()
        assert payload["result"]["scan_type"] == "full_scan"
        assert payload["result"]["summary"]["completed"] == 1
        assert payload["scan_run"]["asset_id"] == scannable_asset.id
        assert models.ScanRun.query.count() == 1

        rejected_local = client.post(
            f"/assets/{scannable_asset.id}/full_scan",
            headers=headers,
            json={"ports": [80, 443], "network": "192.168.1.0/24"},
        )
        assert rejected_local.status_code == 400

        config.db.session.remove()
        config.db.drop_all()


def test_scan_schedule_crud_and_due_processor(monkeypatch: pytest.MonkeyPatch) -> None:
    """Schedules are persisted, run due jobs, and create normal ScanRun records."""
    monkeypatch.setattr(
        schedule_endpoints,
        "run_full_scan",
        lambda target, **kwargs: {
            "target": target,
            "modules": {
                "host_check": {"online": True, "status": "Online", "error": None},
            },
            "summary": {"total_modules": 1, "completed": 1, "failed": 0, "skipped": 0},
            "total_duration_ms": 1.0,
            "error": None,
        },
    )

    with config.app.app_context():
        config.db.drop_all()
        config.db.create_all()

        user = models.User(email="schedule@example.com", passw_hash="hash", role="user")
        config.db.session.add(user)
        config.db.session.commit()
        asset = models.Asset(
            user_id=user.id,
            name="Scheduled Host",
            target="127.0.0.1",
            asset_type="server",
        )
        config.db.session.add(asset)
        config.db.session.commit()

        token = _make_token(user)
        client = config.app.test_client()
        headers = {"Authorization": f"Bearer {token}"}

        created = client.post(
            f"/assets/{asset.id}/scan_schedules",
            headers=headers,
            json={
                "name": "Hourly health check",
                "scan_type": "full_scan",
                "interval_minutes": 60,
                "enabled": True,
                "config": {"profile": "quick"},
            },
        )
        assert created.status_code == 201
        schedule = created.get_json()
        assert schedule["profile"] == "quick"

        listed = client.get(
            f"/assets/{asset.id}/scan_schedules",
            headers=headers,
        )
        assert listed.status_code == 200
        assert len(listed.get_json()) == 1

        schedule_model = config.db.session.get(models.ScanSchedule, schedule["id"])
        schedule_model.next_run_at = datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=1)
        config.db.session.commit()

        processed = schedule_endpoints.process_due_scan_schedules()
        assert processed["processed"] == 1
        assert models.ScanRun.query.count() == 1
        assert models.ScanRun.query.first().results_json["scheduled"] is True

        config.db.session.remove()
        config.db.drop_all()
