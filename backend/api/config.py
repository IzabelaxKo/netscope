import os
import warnings
from urllib.parse import urlsplit

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)

_environment = (
    os.environ.get('NETSCOPE_ENV') or os.environ.get('FLASK_ENV') or 'development'
).strip().lower()
_is_production = _environment == 'production'
_development_origins = 'http://localhost:5173,http://127.0.0.1:5173'
_raw_cors_origins = os.environ.get('CORS_ORIGINS', _development_origins)
_cors_origins = [
    origin.strip().rstrip('/')
    for origin in _raw_cors_origins.split(',')
    if origin.strip()
]
if '*' in _cors_origins:
    raise RuntimeError(
        'CORS_ORIGINS must list trusted origins; wildcard origins are not allowed.'
    )
for _origin in _cors_origins:
    _parsed_origin = urlsplit(_origin)
    if (
        _parsed_origin.scheme not in ('http', 'https')
        or not _parsed_origin.netloc
        or _parsed_origin.path
        or _parsed_origin.query
        or _parsed_origin.fragment
    ):
        raise RuntimeError(f'CORS_ORIGINS contains an invalid origin: {_origin!r}.')

if _is_production:
    if not os.environ.get('CORS_ORIGINS'):
        raise RuntimeError('CORS_ORIGINS must be explicitly configured in production.')
    if not _cors_origins or any(
        not origin.startswith('https://') for origin in _cors_origins
    ):
        raise RuntimeError(
            'Production CORS_ORIGINS must contain trusted HTTPS origins only.'
        )
    if os.environ.get('FLASK_DEBUG', '').strip().lower() in ('1', 'true', 'yes', 'on'):
        raise RuntimeError('FLASK_DEBUG must be disabled in production.')

CORS(app, origins=_cors_origins, supports_credentials=True)

_secret_key = os.environ.get('SECRET_KEY')
if not _secret_key:
    if _is_production:
        raise RuntimeError('SECRET_KEY environment variable must be set in production.')
    warnings.warn(
        'SECRET_KEY is not set; using an insecure development fallback key.',
        RuntimeWarning,
        stacklevel=2,
    )
    _secret_key = 'netscope-dev-secret-key-change-in-production'
elif _is_production and (
    len(_secret_key.encode('utf-8')) < 32
    or _secret_key == 'netscope-dev-secret-key-change-in-production'
):
    raise RuntimeError(
        'Production SECRET_KEY must contain at least 32 bytes of non-default secret material.'
    )

app.config['SECRET_KEY'] = _secret_key
app.config['NETSCOPE_ENV'] = _environment
app.config['CORS_ORIGINS'] = tuple(_cors_origins)
app.config['AUTH_COOKIE_NAME'] = 'session_token'
app.config['AUTH_COOKIE_SECURE'] = _is_production
app.config['AUTH_COOKIE_MAX_AGE'] = 30 * 60
app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024
app.config['MAX_CONCURRENT_DIAGNOSTICS'] = 4
_trusted_hosts = [
    host.strip()
    for host in os.environ.get('TRUSTED_HOSTS', '').split(',')
    if host.strip()
]
if _is_production and not _trusted_hosts:
    raise RuntimeError('TRUSTED_HOSTS must be explicitly configured in production.')
if any('://' in host or '/' in host or '*' in host for host in _trusted_hosts):
    raise RuntimeError(
        'TRUSTED_HOSTS must contain exact hostnames without schemes, paths, '
        'or wildcards.'
    )
if _trusted_hosts:
    app.config['TRUSTED_HOSTS'] = _trusted_hosts
try:
    _trusted_proxy_count = int(os.environ.get('TRUSTED_PROXY_COUNT', '0'))
except ValueError as exc:
    raise RuntimeError('TRUSTED_PROXY_COUNT must be a non-negative integer.') from exc
if _trusted_proxy_count < 0:
    raise RuntimeError('TRUSTED_PROXY_COUNT must be a non-negative integer.')
if _is_production and _trusted_proxy_count < 1:
    raise RuntimeError(
        'TRUSTED_PROXY_COUNT must be set for production behind a trusted reverse proxy.'
    )
app.config['TRUSTED_PROXY_COUNT'] = _trusted_proxy_count
if _trusted_proxy_count:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_trusted_proxy_count,
        x_proto=_trusted_proxy_count,
        x_host=_trusted_proxy_count,
    )

app.config['TELEGRAM_BOT_TOKEN'] = os.environ.get('TELEGRAM_BOT_TOKEN')
app.config['TELEGRAM_BOT_USERNAME'] = os.environ.get(
    'TELEGRAM_BOT_USERNAME',
    '',
).lstrip('@')
app.config['TELEGRAM_WEBHOOK_SECRET'] = os.environ.get('TELEGRAM_WEBHOOK_SECRET')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

app.json.sort_keys = False


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    )
    if request.path in ('/login_user', '/auth/me', '/auth/logout'):
        response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/')
def index():
    return jsonify({'message': 'Welcome to the API'}), 200
