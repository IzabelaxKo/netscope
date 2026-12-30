"""Tests for optional Telegram linking and scan-bot permissions."""

from __future__ import annotations

import datetime
import hashlib
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import parse_qs, urlparse

import flask_sqlalchemy
import jwt
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
_API_DIR = _REPO_ROOT / "backend" / "api"
for path in (_BACKEND_DIR, _API_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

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
import endpoints.telegram_endpoints  # noqa: E402, F401
import endpoints.schedule_endpoints as schedule_endpoints  # noqa: E402
from services import telegram_service  # noqa: E402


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


@pytest.fixture()
def client_and_data(monkeypatch: pytest.MonkeyPatch):
    with config.app.app_context():
        config.db.drop_all()
        config.db.create_all()
        previous_telegram_config = {
            key: config.app.config.get(key)
            for key in (
                "TELEGRAM_BOT_TOKEN",
                "TELEGRAM_BOT_USERNAME",
                "TELEGRAM_WEBHOOK_SECRET",
            )
        }
        config.app.config.update(
            TELEGRAM_BOT_TOKEN="test-token",
            TELEGRAM_BOT_USERNAME="netscope_test_bot",
            TELEGRAM_WEBHOOK_SECRET="test-webhook-secret",
        )
        user = models.User(email="user@example.com", passw_hash="hash", role="user")
        other_user = models.User(email="other@example.com", passw_hash="hash", role="user")
        config.db.session.add_all([user, other_user])
        config.db.session.commit()
        own_asset = models.Asset(
            user_id=user.id,
            name="Own asset",
            target="127.0.0.1",
            asset_type="server",
        )
        other_asset = models.Asset(
            user_id=other_user.id,
            name="Other asset",
            target="127.0.0.1",
            asset_type="server",
        )
        config.db.session.add_all([own_asset, other_asset])
        config.db.session.commit()
        monkeypatch.setattr(telegram_service, "send_telegram_message", lambda *_args: None)
        yield {
            "client": config.app.test_client(),
            "user": user,
            "other_user": other_user,
            "own_asset": own_asset,
            "other_asset": other_asset,
            "token": _make_token(user),
        }
        config.db.session.remove()
        config.db.drop_all()
        config.app.config.update(previous_telegram_config)


def test_link_challenge_links_account_once_and_can_be_revoked(client_and_data) -> None:
    client = client_and_data["client"]
    headers = {"Authorization": f"Bearer {client_and_data['token']}"}

    challenge_response = client.post("/telegram/link_challenge", headers=headers)
    assert challenge_response.status_code == 201
    deep_link = challenge_response.get_json()["deep_link"]
    token = parse_qs(urlparse(deep_link).query)["start"][0]

    webhook_headers = {
        "X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret",
    }
    update = {
        "update_id": 1,
        "message": {
            "text": f"/start {token}",
            "chat": {"id": 777, "type": "private"},
            "from": {"id": 777},
        },
    }
    response = client.post("/telegram/webhook", json=update, headers=webhook_headers)
    assert response.status_code == 200

    status = client.get("/telegram/status", headers=headers).get_json()
    assert status["linked"] is True
    assert status["telegram_verified"] is True
    assert status["notifications_enabled"] is False
    with config.app.app_context():
        link = models.TelegramAccountLink.query.one()
        assert link.user_id == client_and_data["user"].id
        assert link.telegram_user_id == "777"
        assert models.TelegramLinkChallenge.query.count() == 0

    client.post("/telegram/webhook", json=update, headers=webhook_headers)
    with config.app.app_context():
        assert models.TelegramAccountLink.query.count() == 1

    unlink_response = client.delete("/telegram/link", headers=headers)
    assert unlink_response.status_code == 200
    assert client.get("/telegram/status", headers=headers).get_json()["linked"] is False


def test_bot_cannot_schedule_another_users_asset(client_and_data, monkeypatch) -> None:
    replies = []
    monkeypatch.setattr(
        telegram_service,
        "send_telegram_message",
        lambda _chat_id, text: replies.append(text),
    )
    with config.app.app_context():
        user = client_and_data["user"]
        own_asset_id = client_and_data["own_asset"].id
        other_asset_id = client_and_data["other_asset"].id
        config.db.session.add(models.TelegramAccountLink(
            user_id=user.id,
            telegram_user_id="777",
            chat_id="777",
        ))
        config.db.session.commit()
        update = {
            "message": {
                "text": f"/schedule {other_asset_id} host_check 60 Unauthorized",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        }
        telegram_service.process_telegram_update(update)
        assert "not one of your saved assets" in replies[-1]
        assert models.ScanSchedule.query.count() == 0

        update["message"]["text"] = f"/schedule {own_asset_id} host_check 60 Hourly health check"
        telegram_service.process_telegram_update(update)
        schedule = models.ScanSchedule.query.one()
        assert schedule.user_id == user.id
        assert schedule.asset_id == own_asset_id
        assert schedule.name == "Hourly health check"
        assert schedule.interval_minutes == 60

        telegram_service.process_telegram_update({
            "message": {
                "text": f"/pause {schedule.id}",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert schedule.enabled is False
        telegram_service.process_telegram_update({
            "message": {
                "text": f"/resume {schedule.id}",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert schedule.enabled is True
        telegram_service.process_telegram_update({
            "message": {
                "text": f"/schedules",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert f"#{schedule.id} Hourly health check" in replies[-1]
        telegram_service.process_telegram_update({
            "message": {
                "text": f"/delete {schedule.id}",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert models.ScanSchedule.query.count() == 0


def test_webhook_rejects_missing_or_incorrect_secret(client_and_data) -> None:
    response = client_and_data["client"].post(
        "/telegram/webhook",
        json={"update_id": 1},
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
    )
    assert response.status_code == 403


def test_notification_setting_requires_a_linked_account(client_and_data) -> None:
    client = client_and_data["client"]
    headers = {"Authorization": f"Bearer {client_and_data['token']}"}
    response = client.patch("/telegram/notifications", headers=headers, json={"enabled": True})
    assert response.status_code == 409

    with config.app.app_context():
        config.db.session.add(models.TelegramAccountLink(
            user_id=client_and_data["user"].id,
            telegram_user_id="777",
            chat_id="777",
        ))
        config.db.session.commit()
    response = client.patch("/telegram/notifications", headers=headers, json={"enabled": True})
    assert response.status_code == 200
    assert response.get_json()["notifications_enabled"] is True


def test_status_explains_missing_bot_configuration(client_and_data) -> None:
    config.app.config.update(
        TELEGRAM_BOT_TOKEN=None,
        TELEGRAM_BOT_USERNAME=None,
        TELEGRAM_WEBHOOK_SECRET=None,
    )
    client = client_and_data["client"]
    headers = {"Authorization": f"Bearer {client_and_data['token']}"}

    status = client.get("/telegram/status", headers=headers).get_json()
    assert status["enabled"] is False
    assert status["missing_configuration"] == [
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_BOT_USERNAME",
        "TELEGRAM_WEBHOOK_SECRET",
    ]
    assert client.post("/telegram/link_challenge", headers=headers).status_code == 503


def test_link_challenge_is_stored_as_a_hash_and_expires(client_and_data) -> None:
    response = client_and_data["client"].post(
        "/telegram/link_challenge",
        headers={"Authorization": f"Bearer {client_and_data['token']}"},
    )
    token = parse_qs(urlparse(response.get_json()["deep_link"]).query)["start"][0]
    with config.app.app_context():
        challenge = models.TelegramLinkChallenge.query.one()
        assert challenge.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert challenge.token_hash != token
        expires_at = challenge.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.UTC)
        assert expires_at > datetime.datetime.now(datetime.UTC)


def test_expired_link_challenge_cannot_link_account(client_and_data, monkeypatch) -> None:
    replies = []
    monkeypatch.setattr(
        telegram_service,
        "send_telegram_message",
        lambda _chat_id, text: replies.append(text),
    )
    with config.app.app_context():
        user = client_and_data["user"]
        token = "expired-high-entropy-token"
        config.db.session.add(models.TelegramLinkChallenge(
            user_id=user.id,
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            expires_at=datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=1),
        ))
        config.db.session.commit()
        telegram_service.process_telegram_update({
            "message": {
                "text": f"/start {token}",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert "invalid or has expired" in replies[-1]
        assert models.TelegramAccountLink.query.count() == 0
        assert models.TelegramLinkChallenge.query.count() == 0


def test_scan_notifications_are_opt_in(client_and_data, monkeypatch) -> None:
    messages = []
    monkeypatch.setattr(
        telegram_service,
        "send_telegram_message",
        lambda chat_id, text: messages.append((chat_id, text)),
    )
    with config.app.app_context():
        user = client_and_data["user"]
        link = models.TelegramAccountLink(
            user_id=user.id,
            telegram_user_id="777",
            chat_id="777",
        )
        schedule = models.ScanSchedule(
            asset_id=client_and_data["own_asset"].id,
            user_id=user.id,
            name="Daily check",
            scan_type="host_check",
            config_json={},
            interval_minutes=1440,
            enabled=True,
            next_run_at=datetime.datetime.now(datetime.UTC),
        )
        config.db.session.add_all([link, schedule])
        config.db.session.commit()

        telegram_service.notify_scan_completion(schedule, "completed")
        assert messages == []

        link.notifications_enabled = True
        config.db.session.commit()
        telegram_service.notify_scan_completion(schedule, "completed")
        assert len(messages) == 1
        assert messages[0][0] == "777"
        assert "Daily check" in messages[0][1]
        assert "completed" in messages[0][1]


def test_bot_run_now_uses_the_existing_schedule_executor(client_and_data, monkeypatch) -> None:
    replies = []
    monkeypatch.setattr(
        telegram_service,
        "send_telegram_message",
        lambda _chat_id, text: replies.append(text),
    )
    monkeypatch.setattr(
        schedule_endpoints,
        "_execute_schedule",
        lambda _schedule: ({"scan_type": "host_check"}, "completed", None),
    )
    with config.app.app_context():
        user = client_and_data["user"]
        schedule = models.ScanSchedule(
            asset_id=client_and_data["own_asset"].id,
            user_id=user.id,
            name="Run now test",
            scan_type="host_check",
            config_json={},
            interval_minutes=60,
            enabled=True,
            next_run_at=datetime.datetime.now(datetime.UTC),
        )
        config.db.session.add_all([
            models.TelegramAccountLink(
                user_id=user.id,
                telegram_user_id="777",
                chat_id="777",
            ),
            schedule,
        ])
        config.db.session.commit()

        telegram_service.process_telegram_update({
            "message": {
                "text": f"/run {schedule.id}",
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777},
            },
        })
        assert schedule.last_status == "completed"
        assert schedule.last_run_at is not None
        assert "finished with status: completed" in replies[-1]
