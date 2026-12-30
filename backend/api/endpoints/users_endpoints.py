import datetime
import hashlib
import secrets
from functools import wraps

import jwt
from config import app, db
from flask import g, jsonify, make_response, request
from flask_bcrypt import Bcrypt
from models import RevokedToken, User
from sqlalchemy.exc import IntegrityError

from security_controls import diagnostic_semaphore, rate_limiter

bcrypt = Bcrypt(app)

_DIAGNOSTIC_ENDPOINTS = frozenset({
    'run_asset_port_scan',
    'run_asset_host_check',
    'run_asset_dns_lookup',
    'run_asset_http_check',
    'run_asset_tls_check',
    'run_asset_host_discovery',
    'run_asset_full_scan',
    'run_scan_schedule',
    'process_due_scan_schedules_endpoint',
    'user_create_scan_run',
})


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        token_from_cookie = False
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()
        elif app.config['AUTH_COOKIE_NAME'] in request.cookies:
            token = request.cookies.get(app.config['AUTH_COOKIE_NAME'])
            token_from_cookie = True

        if not token:
            return jsonify({'error': 'Token is missing'}), 401

        try:
            payload = jwt.decode(
                token,
                app.config['SECRET_KEY'],
                algorithms=['HS256'],
                options={'require': ['exp', 'iat', 'jti', 'user_id']},
            )
            if token_from_cookie and request.method not in ('GET', 'HEAD', 'OPTIONS'):
                origin = request.headers.get('Origin')
                if origin not in app.config['CORS_ORIGINS']:
                    return (
                        jsonify({'error': 'A trusted Origin header is required.'}),
                        403,
                    )
            if RevokedToken.query.filter_by(jti=payload['jti']).first():
                return jsonify({'error': 'Token has been revoked'}), 401
            current_user = db.session.get(User, payload['user_id'])
            if not current_user:
                return jsonify({'error': 'User not found'}), 401
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token'}), 401

        if request.endpoint in _DIAGNOSTIC_ENDPOINTS:
            if not rate_limiter.allow(f'diagnostics:{current_user.id}', 12, 60):
                return (
                    jsonify({
                        'error': (
                            'Diagnostic request limit reached. Try again shortly.'
                        )
                    }),
                    429,
                )
            if not diagnostic_semaphore.acquire(blocking=False):
                return (
                    jsonify({
                        'error': (
                            'Diagnostic capacity is busy. Try again shortly.'
                        )
                    }),
                    429,
                )

        g.auth_token_payload = payload
        g.authenticated_user_id = current_user.id
        try:
            return f(current_user, *args, **kwargs)
        finally:
            if request.endpoint in _DIAGNOSTIC_ENDPOINTS:
                diagnostic_semaphore.release()

    return decorated


def _trusted_request_origin() -> bool:
    origin = request.headers.get('Origin')
    return origin is None or origin in app.config['CORS_ORIGINS']


def _auth_request_limit(
    scope: str,
    identity: str,
    limit: int,
    window_seconds: int,
) -> bool:
    identity_hash = hashlib.sha256(identity.encode('utf-8')).hexdigest()
    return rate_limiter.allow(f'auth:{scope}:{identity_hash}', limit, window_seconds)


def _password_byte_length(password: str) -> int | None:
    try:
        return len(password.encode('utf-8'))
    except UnicodeEncodeError:
        return None


@app.route('/users', methods=['POST'])
def create_user():
    remote_addr = request.remote_addr or 'unknown'
    if not _auth_request_limit('register-ip', remote_addr, 5, 3600):
        return (
            jsonify({'error': 'Account creation limit reached. Try again later.'}),
            429,
        )
    if not _trusted_request_origin():
        return jsonify({'error': 'Untrusted Origin.'}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required'}), 400

    email = data.get('email')
    password = data.get('password')

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({'error': 'Email and password are required'}), 400

    email = email.strip()
    if not email or len(email) > 120 or email.count('@') != 1 or any(c.isspace() for c in email):
        return jsonify({'error': 'A valid email address is required'}), 400
    try:
        email.encode('utf-8')
    except UnicodeEncodeError:
        return jsonify({'error': 'A valid email address is required'}), 400
    if not password:
        return jsonify({'error': 'Email and password are required'}), 400
    if len(password) < 12:
        return jsonify({'error': 'Password must be at least 12 characters long.'}), 400
    password_bytes = _password_byte_length(password)
    if password_bytes is None:
        return jsonify({'error': 'Password contains invalid characters.'}), 400
    if password_bytes > 72:
        return jsonify({'error': 'Password must not exceed 72 UTF-8 bytes.'}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'An account with this email already exists'}), 409

    hashed_pwd = bcrypt.generate_password_hash(password).decode('utf-8')

    user = User(email=email, passw_hash=hashed_pwd, role='user')
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        if User.query.filter_by(email=email).first():
            return jsonify({'error': 'An account with this email already exists'}), 409
        raise

    app.logger.info('Account created for user_id=%s', user.id)
    return jsonify(user.to_json()), 201

@app.route('/users', methods=['GET'])
@token_required
def get_users(current_user):
    if current_user.role != 'admin':
        return jsonify({'error': 'Administrator access is required.'}), 403
    users = User.query.all()
    return jsonify([user.to_json() for user in users]), 200

@app.route('/users/<int:user_id>', methods=['GET'])
@token_required
def get_user(current_user, user_id):
    if current_user.role != 'admin' and current_user.id != user_id:
        return jsonify({'error': 'You do not have permission to view this user.'}), 403
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({'error': 'User not found.'}), 404
    return jsonify(user.to_json()), 200

@app.route('/users/<int:user_id>', methods=['DELETE'])
@token_required
def delete_user(current_user, user_id):
    if current_user.role != 'admin':
        return jsonify({'error': 'Administrator access is required.'}), 403
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({'error': 'User not found.'}), 404
    db.session.delete(user)
    db.session.commit()
    return jsonify({'message': 'User deleted'}), 200

@app.route('/login_user', methods=['POST'])
def login_user():
    remote_addr = request.remote_addr or 'unknown'
    if not _auth_request_limit('login-ip', remote_addr, 300, 900):
        return jsonify({'error': 'Login attempt limit reached. Try again later.'}), 429
    if not _trusted_request_origin():
        return jsonify({'error': 'Untrusted Origin.'}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required'}), 400
    email = data.get('email')
    password = data.get('password')

    if (
        not isinstance(email, str)
        or not isinstance(password, str)
        or not email
        or not password
    ):
        return jsonify({'error': 'Email and password are required'}), 400
    try:
        email.encode('utf-8')
    except UnicodeEncodeError:
        app.logger.warning('Authentication failed.')
        return jsonify({'error': 'Invalid email or password'}), 401
    if not _auth_request_limit('login-account', email.strip().lower(), 10, 900):
        return jsonify({'error': 'Login attempt limit reached. Try again later.'}), 429
    password_bytes = _password_byte_length(password)
    if password_bytes is None or password_bytes > 72:
        app.logger.warning('Authentication failed.')
        return jsonify({'error': 'Invalid email or password'}), 401

    user = User.query.filter_by(email=email).first()
    if not user or not bcrypt.check_password_hash(user.passw_hash, password):
        app.logger.warning('Authentication failed.')
        return jsonify({'error': 'Invalid email or password'}), 401

    now = datetime.datetime.now(datetime.UTC)
    expires_at = now + datetime.timedelta(seconds=app.config['AUTH_COOKIE_MAX_AGE'])
    token_id = secrets.token_urlsafe(24)
    token = jwt.encode(
        {
            'user_id': user.id,
            'jti': token_id,
            'iat': now,
            'exp': expires_at,
        },
        app.config['SECRET_KEY'],
        algorithm='HS256',
    )
    app.logger.info('Authentication succeeded for user_id=%s', user.id)

    response_data = {'message': 'Login successful', 'user': user.to_json()}
    if request.headers.get('Origin'):
        response = make_response(jsonify(response_data), 200)
        response.set_cookie(
            app.config['AUTH_COOKIE_NAME'],
            token,
            max_age=app.config['AUTH_COOKIE_MAX_AGE'],
            httponly=True,
            secure=app.config['AUTH_COOKIE_SECURE'],
            samesite='Strict',
            path='/',
        )
        return response

    response_data['token'] = token
    return jsonify(response_data), 200

@app.route('/auth/me', methods=['GET'])
@token_required
def get_current_user(current_user):
    return jsonify({'user': current_user.to_json()}), 200


@app.route('/auth/logout', methods=['POST'])
@token_required
def logout(current_user):
    payload = g.auth_token_payload
    expires_at = datetime.datetime.fromtimestamp(payload['exp'], datetime.UTC)
    db.session.add(RevokedToken(jti=payload['jti'], expires_at=expires_at))
    RevokedToken.query.filter(
        RevokedToken.expires_at < datetime.datetime.now(datetime.UTC)
    ).delete()
    db.session.commit()

    response = make_response(jsonify({'message': 'Signed out successfully.'}), 200)
    response.delete_cookie(
        app.config['AUTH_COOKIE_NAME'],
        path='/',
        secure=app.config['AUTH_COOKIE_SECURE'],
        httponly=True,
        samesite='Strict',
    )
    app.logger.info('Authentication session revoked for user_id=%s', current_user.id)
    return response


