from __future__ import annotations

import datetime
import os
from pathlib import Path
import subprocess
import sys

import flask_sqlalchemy
import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_API_DIR = _REPO_ROOT / 'backend' / 'api'
if str(_API_DIR) not in sys.path:
    sys.path.insert(0, str(_API_DIR))

_ORIG_INIT_APP = flask_sqlalchemy.SQLAlchemy.init_app


def _in_memory_init_app(self, app, *args, **kwargs):
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['TESTING'] = True
    return _ORIG_INIT_APP(self, app, *args, **kwargs)


flask_sqlalchemy.SQLAlchemy.init_app = _in_memory_init_app
os.environ.setdefault('SECRET_KEY', 'test-secret-key-at-least-32-bytes-long')
try:
    import config  # noqa: E402
finally:
    flask_sqlalchemy.SQLAlchemy.init_app = _ORIG_INIT_APP

import models  # noqa: E402
import endpoints.users_endpoints  # noqa: E402, F401
import endpoints.assets_endpoints  # noqa: E402, F401
import endpoints.user_endpoints  # noqa: E402, F401
import endpoints.admin_endpoints  # noqa: E402, F401
import endpoints.diagnostics_endpoints  # noqa: E402, F401
import endpoints.schedule_endpoints  # noqa: E402, F401
from security_controls import rate_limiter  # noqa: E402


@pytest.fixture()
def client_and_data():
    with config.app.app_context():
        config.db.drop_all()
        config.db.create_all()
        rate_limiter.reset()

        user = models.User(
            email='user@example.com',
            passw_hash=endpoints.users_endpoints.bcrypt.generate_password_hash(
                'long-enough-password',
            ).decode('utf-8'),
            role='user',
        )
        other_user = models.User(
            email='other@example.com',
            passw_hash='unused',
            role='user',
        )
        config.db.session.add_all([user, other_user])
        config.db.session.commit()
        asset = models.Asset(
            user_id=other_user.id,
            name='Other account asset',
            target='127.0.0.1',
            asset_type='server',
        )
        config.db.session.add(asset)
        config.db.session.commit()

        yield {
            'client': config.app.test_client(),
            'user': user,
            'other_user': other_user,
            'asset_id': asset.id,
        }

        config.db.session.remove()
        config.db.drop_all()


def test_browser_session_is_http_only_origin_checked_and_revocable(
    client_and_data,
) -> None:
    client = client_and_data['client']
    blocked_login = client.post(
        '/login_user',
        headers={'Origin': 'https://attacker.example'},
        json={'email': 'user@example.com', 'password': 'long-enough-password'},
    )
    assert blocked_login.status_code == 403

    response = client.post(
        '/login_user',
        headers={'Origin': 'http://localhost:5173'},
        json={'email': 'user@example.com', 'password': 'long-enough-password'},
    )

    assert response.status_code == 200
    assert 'token' not in response.get_json()
    set_cookie = response.headers['Set-Cookie']
    assert 'HttpOnly' in set_cookie
    assert 'SameSite=Strict' in set_cookie
    assert client.get('/auth/me').status_code == 200

    assert client.post('/auth/logout').status_code == 403
    untrusted = client.post(
        '/auth/logout',
        headers={'Origin': 'https://attacker.example'},
    )
    assert untrusted.status_code == 403
    logout_response = client.post(
        '/auth/logout',
        headers={'Origin': 'http://localhost:5173'},
    )
    assert logout_response.status_code == 200
    assert 'Max-Age=0' in logout_response.headers['Set-Cookie']
    assert client.get('/auth/me').status_code == 401


def test_non_browser_login_issues_revocable_bearer_token(client_and_data) -> None:
    client = client_and_data['client']
    response = client.post(
        '/login_user',
        json={'email': 'user@example.com', 'password': 'long-enough-password'},
    )
    token = response.get_json()['token']
    headers = {'Authorization': f'Bearer {token}'}

    assert client.get('/auth/me', headers=headers).status_code == 200
    assert client.post('/auth/logout', headers=headers).status_code == 200
    assert client.get('/auth/me', headers=headers).status_code == 401


def test_registration_enforces_password_bounds_and_auth_throttle(
    client_and_data,
) -> None:
    client = client_and_data['client']
    weak_password = client.post(
        '/users',
        json={'email': 'new@example.com', 'password': 'short'},
    )
    assert weak_password.status_code == 400
    excessive_password = client.post(
        '/users',
        json={'email': 'new@example.com', 'password': 'x' * 73},
    )
    assert excessive_password.status_code == 400

    for _ in range(10):
        response = client.post(
            '/login_user',
            json={'email': 'missing@example.com', 'password': 'wrong-password'},
        )
        assert response.status_code == 401

    limited = client.post(
        '/login_user',
        json={'email': 'missing@example.com', 'password': 'wrong-password'},
    )
    assert limited.status_code == 429


def test_diagnostic_requests_have_a_per_account_limit(client_and_data) -> None:
    client = client_and_data['client']
    login = client.post(
        '/login_user',
        json={'email': 'user@example.com', 'password': 'long-enough-password'},
    )
    headers = {'Authorization': f"Bearer {login.get_json()['token']}"}

    for _ in range(12):
        response = client.post('/assets/999/port_scan', headers=headers, json={})
        assert response.status_code == 404

    limited = client.post('/assets/999/port_scan', headers=headers, json={})
    assert limited.status_code == 429


def test_user_cannot_access_another_users_schedules(client_and_data) -> None:
    with config.app.app_context():
        schedule = models.ScanSchedule(
            asset_id=client_and_data['asset_id'],
            user_id=client_and_data['other_user'].id,
            name='Other account schedule',
            scan_type='host_check',
            config_json={},
            interval_minutes=60,
            enabled=True,
            next_run_at=datetime.datetime.now(datetime.UTC),
        )
        config.db.session.add(schedule)
        config.db.session.commit()
        schedule_id = schedule.id

    client = client_and_data['client']
    login = client.post(
        '/login_user',
        json={'email': 'user@example.com', 'password': 'long-enough-password'},
    )
    response = client.post(
        f'/scan_schedules/{schedule_id}/run',
        headers={'Authorization': f"Bearer {login.get_json()['token']}"},
    )
    assert response.status_code == 403


def test_api_responses_include_baseline_security_headers(client_and_data) -> None:
    response = client_and_data['client'].get('/')

    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Referrer-Policy'] == 'strict-origin-when-cross-origin'


def test_production_configuration_rejects_missing_secrets() -> None:
    env = os.environ.copy()
    env.update({
        'NETSCOPE_ENV': 'production',
        'SECRET_KEY': '',
        'CORS_ORIGINS': 'https://netscope.example',
        'TRUSTED_HOSTS': 'netscope.example',
        'TRUSTED_PROXY_COUNT': '1',
        'FLASK_DEBUG': '0',
        'PYTHONPATH': str(_API_DIR),
    })
    result = subprocess.run(
        [sys.executable, '-c', 'import config'],
        cwd=_API_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert 'SECRET_KEY environment variable must be set in production' in result.stderr


def test_production_configuration_rejects_debug_mode() -> None:
    env = os.environ.copy()
    env.update({
        'NETSCOPE_ENV': 'production',
        'SECRET_KEY': 's' * 48,
        'CORS_ORIGINS': 'https://netscope.example',
        'TRUSTED_HOSTS': 'netscope.example',
        'TRUSTED_PROXY_COUNT': '1',
        'FLASK_DEBUG': '1',
        'PYTHONPATH': str(_API_DIR),
    })
    result = subprocess.run(
        [sys.executable, '-c', 'import config'],
        cwd=_API_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert 'FLASK_DEBUG must be disabled in production' in result.stderr


def test_production_configuration_accepts_explicit_https_proxy_settings() -> None:
    env = os.environ.copy()
    env.update({
        'NETSCOPE_ENV': 'production',
        'SECRET_KEY': 's' * 48,
        'CORS_ORIGINS': 'https://netscope.example',
        'TRUSTED_HOSTS': 'netscope.example',
        'TRUSTED_PROXY_COUNT': '1',
        'FLASK_DEBUG': '0',
        'PYTHONPATH': str(_API_DIR),
    })
    result = subprocess.run(
        [sys.executable, '-c', 'import config'],
        cwd=_API_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
