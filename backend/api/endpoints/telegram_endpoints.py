import datetime
import hashlib
import hmac
import secrets

from config import app, db
from endpoints.users_endpoints import token_required
from flask import jsonify, request
from models import TelegramAccountLink, TelegramLinkChallenge
from services.telegram_service import process_telegram_update

LINK_CHALLENGE_MINUTES = 10


def _missing_bot_configuration() -> list[str]:
    required = (
        'TELEGRAM_BOT_TOKEN',
        'TELEGRAM_BOT_USERNAME',
        'TELEGRAM_WEBHOOK_SECRET',
    )
    return [key for key in required if not app.config.get(key)]


def _bot_configured() -> bool:
    return not _missing_bot_configuration()


@app.route('/telegram/status', methods=['GET'])
@token_required
def telegram_status(current_user):
    link = TelegramAccountLink.query.filter_by(user_id=current_user.id).first()
    return jsonify({
        'enabled': _bot_configured(),
        'linked': bool(link),
        'telegram_verified': bool(link),
        'notifications_enabled': bool(link and link.notifications_enabled),
        'bot_username': app.config.get('TELEGRAM_BOT_USERNAME') if _bot_configured() else None,
        'missing_configuration': _missing_bot_configuration(),
    }), 200


@app.route('/telegram/link_challenge', methods=['POST'])
@token_required
def telegram_create_link_challenge(current_user):
    if not _bot_configured():
        return jsonify({'error': 'Telegram linking is not configured on this server.'}), 503
    if TelegramAccountLink.query.filter_by(user_id=current_user.id).first():
        return jsonify({'error': 'A Telegram account is already linked.'}), 409

    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode('utf-8')).hexdigest()
    TelegramLinkChallenge.query.filter_by(user_id=current_user.id).delete()
    challenge = TelegramLinkChallenge(
        user_id=current_user.id,
        token_hash=token_hash,
        expires_at=datetime.datetime.now(datetime.UTC)
        + datetime.timedelta(minutes=LINK_CHALLENGE_MINUTES),
    )
    db.session.add(challenge)
    db.session.commit()
    return jsonify({
        'deep_link': f"https://t.me/{app.config['TELEGRAM_BOT_USERNAME']}?start={raw_token}",
        'expires_in_seconds': LINK_CHALLENGE_MINUTES * 60,
    }), 201


@app.route('/telegram/link', methods=['DELETE'])
@token_required
def telegram_unlink(current_user):
    TelegramAccountLink.query.filter_by(user_id=current_user.id).delete()
    TelegramLinkChallenge.query.filter_by(user_id=current_user.id).delete()
    db.session.commit()
    app.logger.info('Telegram account unlinked: user_id=%s', current_user.id)
    return jsonify({'message': 'Telegram account unlinked.'}), 200


@app.route('/telegram/notifications', methods=['PATCH'])
@token_required
def telegram_update_notifications(current_user):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('enabled'), bool):
        return jsonify({'error': 'enabled must be a boolean.'}), 400
    link = TelegramAccountLink.query.filter_by(user_id=current_user.id).first()
    if not link:
        return jsonify({'error': 'Link a Telegram account before changing notifications.'}), 409
    link.notifications_enabled = data['enabled']
    db.session.commit()
    return jsonify({'notifications_enabled': link.notifications_enabled}), 200


@app.route('/telegram/webhook', methods=['POST'])
def telegram_webhook():
    if not _bot_configured():
        return jsonify({'error': 'Telegram webhook is not configured.'}), 503
    received_secret = request.headers.get('X-Telegram-Bot-Api-Secret-Token', '')
    if not hmac.compare_digest(received_secret, app.config['TELEGRAM_WEBHOOK_SECRET']):
        return jsonify({'error': 'Invalid webhook secret.'}), 403
    update = request.get_json(silent=True)
    if not isinstance(update, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400
    process_telegram_update(update)
    return '', 200
