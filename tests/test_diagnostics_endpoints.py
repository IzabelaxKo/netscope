"""Tests for backend/api/enpoints/diagnostics_endpoints.py."""

from __future__ import annotations

import datetime
import os
from pathlib import Path
import socket
import sys
import threading

import flask_sqlalchemy  # noqa: E402
import jwt
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_API_DIR = _REPO_ROOT / "backend" / "api"
if str(_API_DIR) not in sys.path:
    sys.path.insert(0, str(_API_DIR))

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
import enpoints.users_endpoints  # noqa: E402, F401
import enpoints.user_endpoints  # noqa: E402, F401
import enpoints.admin_endpoints  # noqa: E402, F401
import enpoints.diagnostics_endpoints  # noqa: E402, F401


def _start_tcp_server() -> tuple[socket.socket, int, threading.Event, threading.Thread]:
    """Start a temporary localhost IPv4 TCP server on an ephemeral port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    server.settimeout(0.1)
    port = server.getsockname()[1]
    stop_event = threading.Event()

    def _accept_loop() -> None:
        while not stop_event.is_set():
            try:
                conn, _addr = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            else:
                conn.close()

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    return server, port, stop_event, thread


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


@pytest.fixture()
def client_and_data():
    """Provide a Flask test client backed by a fresh in-memory SQLite database."""
    with config.app.app_context():
        config.db.drop_all()
        config.db.create_all()

        user = models.User(email="user@example.com", passw_hash="hash", role="user")
        other_user = models.User(email="other@example.com", passw_hash="hash", role="user")
        admin = models.User(email="admin@example.com", passw_hash="hash", role="admin")
        config.db.session.add_all([user, other_user, admin])
        config.db.session.commit()

        public_asset = models.Asset(
            user_id=user.id,
            name="Localhost Server",
            target="127.0.0.1",
            asset_type="server",
        )
        private_asset = models.Asset(
            user_id=user.id,
            name="Private Portal",
            target="http://127.0.0.1/portal",
            asset_type="private_page",
        )
        config.db.session.add_all([public_asset, private_asset])
        config.db.session.commit()

        yield {
            "client": config.app.test_client(),
            "user": user,
            "other_user": other_user,
            "admin": admin,
            "user_token": _make_token(user),
            "other_token": _make_token(other_user),
            "admin_token": _make_token(admin),
            "public_asset_id": public_asset.id,
            "private_asset_id": private_asset.id,
        }

        config.db.session.remove()
        config.db.drop_all()


def test_port_scan_and_host_check_endpoints_with_localhost_server(client_and_data) -> None:
    """Endpoints should invoke network_engine/HostChecker and persist ScanRun records."""
    server, open_port, stop_event, thread = _start_tcp_server()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp:
        tmp.bind(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]

    client = client_and_data["client"]
    headers = {"Authorization": f"Bearer {client_and_data['user_token']}"}
    asset_id = client_and_data["public_asset_id"]

    try:
        port_res = client.post(
            f"/assets/{asset_id}/port_scan",
            headers=headers,
            json={"ports": [closed_port, open_port], "timeout": 3.0, "max_workers": 4},
        )
        assert port_res.status_code == 200
        port_data = port_res.get_json()
        assert port_data["result"]["scan_type"] == "port_scan"
        assert port_data["result"]["summary"]["open"] == 1
        assert port_data["result"]["summary"]["closed"] == 1
        assert port_data["scan_run"]["asset_id"] == asset_id

        host_res = client.post(
            f"/assets/{asset_id}/host_check",
            headers=headers,
            json={"ports": [open_port], "timeout": 1.0},
        )
        assert host_res.status_code == 200
        host_data = host_res.get_json()
        assert host_data["result"]["scan_type"] == "host_check"
        assert host_data["result"]["online"] is True
        assert host_data["result"]["status"] == "Online"
        assert host_data["scan_run"]["asset_id"] == asset_id

        with config.app.app_context():
            assert models.ScanRun.query.count() == 2
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_private_asset_requires_authorization_for_user_but_not_admin(client_and_data) -> None:
    """Private assets require accepted authorization for regular users, while admins can inspect."""
    server, open_port, stop_event, thread = _start_tcp_server()
    client = client_and_data["client"]
    private_id = client_and_data["private_asset_id"]

    try:
        user_res = client.post(
            f"/assets/{private_id}/port_scan",
            headers={"Authorization": f"Bearer {client_and_data['user_token']}"},
            json={"ports": [open_port], "timeout": 0.5, "max_workers": 1},
        )
        assert user_res.status_code == 403

        other_res = client.post(
            f"/assets/{client_and_data['public_asset_id']}/host_check",
            headers={"Authorization": f"Bearer {client_and_data['other_token']}"},
            json={"ports": [open_port], "timeout": 0.5},
        )
        assert other_res.status_code == 403

        admin_res = client.post(
            f"/assets/{private_id}/host_check",
            headers={"Authorization": f"Bearer {client_and_data['admin_token']}"},
            json={"ports": [open_port], "timeout": 0.5},
        )
        assert admin_res.status_code == 200
        assert admin_res.get_json()["result"]["target"] == "127.0.0.1"
        assert admin_res.get_json()["result"]["online"] is True
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_public_port_scan_requires_admin_approval_for_owned_target(
    client_and_data,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Public scans require an active target-bound admin approval and retain owner isolation."""
    client = client_and_data["client"]
    user_headers = {"Authorization": f"Bearer {client_and_data['user_token']}"}
    other_headers = {"Authorization": f"Bearer {client_and_data['other_token']}"}
    admin_headers = {"Authorization": f"Bearer {client_and_data['admin_token']}"}

    with config.app.app_context():
        asset = models.Asset(
            user_id=client_and_data["user"].id,
            name="Approved Public Domain",
            target="93.184.216.34",
            asset_type="domain",
        )
        config.db.session.add(asset)
        config.db.session.commit()
        asset_id = asset.id

    def fake_port_scan(target, ports, timeout, max_workers, *, allow_public=False):
        assert target == "93.184.216.34"
        assert allow_public is True
        return {
            "target": target,
            "resolved_ip": target,
            "ports": [],
            "summary": {"total": len(ports), "open": 0, "closed": 0, "unknown": 0},
            "total_duration_ms": 0.1,
            "error": None,
        }

    monkeypatch.setattr(
        enpoints.diagnostics_endpoints,
        "scan_ports",
        fake_port_scan,
    )

    denied = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=user_headers,
        json={"ports": [80]},
    )
    assert denied.status_code == 403

    foreign_request = client.post(
        "/user/authorization_requests",
        headers=other_headers,
        json={"asset_id": asset_id, "document_path": "proof.txt"},
    )
    assert foreign_request.status_code == 403
    foreign_asset_edit = client.post(
        f"/user/asset_edit/{asset_id}",
        headers=other_headers,
        json={"user_id": client_and_data["other_user"].id},
    )
    assert foreign_asset_edit.status_code == 403
    user_role_escalation = client.post(
        f"/admin/user_edit/{client_and_data['other_user'].id}",
        headers=other_headers,
        json={"role": "admin"},
    )
    assert user_role_escalation.status_code == 403

    request_response = client.post(
        "/user/authorization_requests",
        headers=user_headers,
        json={
            "asset_id": asset_id,
            "expires_in_days": 30,
        },
    )
    assert request_response.status_code == 201
    authorization_id = request_response.get_json()["id"]
    assert request_response.get_json()["authorized_target"] == "93.184.216.34"

    user_approval = client.post(
        f"/admin/authorization_requests/{authorization_id}",
        headers=user_headers,
        json={"status": "accepted"},
    )
    assert user_approval.status_code == 403

    accepted = client.post(
        f"/admin/authorization_requests/{authorization_id}",
        headers=admin_headers,
        json={"status": "accepted"},
    )
    assert accepted.status_code == 200

    foreign_scan = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=other_headers,
        json={"ports": [80]},
    )
    assert foreign_scan.status_code == 403

    unsupported_port = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=user_headers,
        json={"ports": [8443]},
    )
    assert unsupported_port.status_code == 400

    allowed_scan = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=user_headers,
        json={"ports": [80]},
    )
    assert allowed_scan.status_code == 200
    assert allowed_scan.get_json()["result"]["scan_type"] == "port_scan"

    def fake_full_scan(target, **kwargs):
        assert target == "93.184.216.34"
        assert kwargs["allow_public"] is True
        return {
            "target": target,
            "modules": {},
            "summary": {"total_modules": 0, "completed": 0, "failed": 0, "skipped": 0},
            "total_duration_ms": 0.1,
            "error": None,
        }

    monkeypatch.setattr(
        enpoints.diagnostics_endpoints,
        "run_full_scan",
        fake_full_scan,
    )
    allowed_full_scan = client.post(
        f"/assets/{asset_id}/full_scan",
        headers=user_headers,
        json={"ports": [80], "probe_ports": [443]},
    )
    assert allowed_full_scan.status_code == 200


def test_admin_can_accept_legacy_request_and_bind_current_asset_target(
    client_and_data,
) -> None:
    """Allow explicit approval to bind a legacy request to the current asset target."""
    client = client_and_data["client"]
    admin_headers = {"Authorization": f"Bearer {client_and_data['admin_token']}"}

    with config.app.app_context():
        asset = models.Asset(
            user_id=client_and_data["user"].id,
            name="Legacy Authorization Asset",
            target="legacy.example.com",
            asset_type="domain",
        )
        config.db.session.add(asset)
        config.db.session.flush()
        auth_request = models.AuthorizationRequest(
            asset_id=asset.id,
            document_path="proof.txt",
            authorized_target=None,
            status="pending",
            expires_at=datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30),
        )
        config.db.session.add(auth_request)
        config.db.session.commit()
        request_id = auth_request.id

    response = client.post(
        f"/admin/authorization_requests/{request_id}",
        headers=admin_headers,
        json={"status": "accepted"},
    )

    assert response.status_code == 200
    result = response.get_json()
    assert result["status"] == "accepted"
    assert result["authorized_target"] == "legacy.example.com"


def test_invalid_scan_parameters_return_400(client_and_data) -> None:
    """Invalid ports, timeout, or worker counts should return HTTP 400."""
    client = client_and_data["client"]
    headers = {"Authorization": f"Bearer {client_and_data['user_token']}"}
    asset_id = client_and_data["public_asset_id"]

    bad_ports = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=headers,
        json={"ports": [0, 70000], "timeout": 1.0, "max_workers": 5},
    )
    assert bad_ports.status_code == 400

    bad_workers = client.post(
        f"/assets/{asset_id}/port_scan",
        headers=headers,
        json={"ports": [80], "timeout": 1.0, "max_workers": 50},
    )
    assert bad_workers.status_code == 400

    bad_timeout = client.post(
        f"/assets/{asset_id}/host_check",
        headers=headers,
        json={"ports": [80], "timeout": 10.0},
    )
    assert bad_timeout.status_code == 400
