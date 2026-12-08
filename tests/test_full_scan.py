"""Tests for backend/engine/full_scan.py and POST /assets/<id>/full_scan."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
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
try:
    import config  # noqa: E402
finally:
    flask_sqlalchemy.SQLAlchemy.init_app = _ORIG_INIT_APP

import models  # noqa: E402
import enpoints.diagnostics_endpoints  # noqa: E402, F401


def _make_token(user: models.User) -> str:
    return jwt.encode(
        {
            "user_id": user.id,
            "email": user.email,
            "role": user.role,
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
        lambda host, probe_ports, timeout: {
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
        lambda hostname, port=443, timeout=5.0: {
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
    monkeypatch.setattr(
        full_scan,
        "_run_discovery",
        lambda network, timeout: {
            "network": network,
            "hosts": [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "hostname": "gw"}],
            "summary": {"discovered": 1, "scanned_hosts": 254},
            "total_duration_ms": 50.0,
            "error": None,
        },
    )
    result = run_full_scan("https://example.com", network="192.168.1.0/24", timeout=2.0)

    assert result["target"] == "example.com"
    assert result["error"] is None
    assert result["summary"] == {
        "total_modules": 7,
        "completed": 6,
        "failed": 0,
        "skipped": 1,
    }
    assert result["modules"]["port_scan"]["skipped"] is True
    assert result["modules"]["ptr_lookup"]["hostnames"] == ["example.com"]
    assert result["modules"]["host_discovery"]["summary"]["discovered"] == 1
    json.dumps(result)


def test_run_full_scan_cidr_skips_single_host_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    """When target is a CIDR subnet, single-host modules are skipped and discovery runs."""
    monkeypatch.setattr(
        full_scan,
        "_run_discovery",
        lambda network, timeout: {
            "network": network,
            "hosts": [],
            "summary": {"discovered": 0, "scanned_hosts": 254},
            "total_duration_ms": 12.0,
            "error": None,
        },
    )

    result = run_full_scan("192.168.1.0/24")

    assert result["summary"]["completed"] == 1
    assert result["summary"]["skipped"] == 6
    assert result["modules"]["host_discovery"]["network"] == "192.168.1.0/24"
    assert result["modules"]["host_check"]["skipped"] is True


def test_run_full_scan_validates_inputs() -> None:
    """Invalid target, ports, or timeout raise ValueError."""
    with pytest.raises(ValueError):
        run_full_scan("")
    with pytest.raises(ValueError):
        run_full_scan("example.com", ports=[0])
    with pytest.raises(ValueError):
        run_full_scan("example.com", timeout=10.0)


def test_full_scan_endpoint_persists_scan_run_and_enforces_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /assets/<id>/full_scan runs full scan, enforces auth, and stores ScanRun."""
    monkeypatch.setattr(
        enpoints.diagnostics_endpoints,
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

        config.db.session.remove()
        config.db.drop_all()
