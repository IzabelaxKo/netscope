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
