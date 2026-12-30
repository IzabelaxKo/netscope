import datetime
import hashlib
import json
import logging
import urllib.error
import urllib.request

from config import app, db
from models import (
    Asset,
    ScanSchedule,
    TelegramAccountLink,
    TelegramLinkChallenge,
    User,
)
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

logger = logging.getLogger(__name__)
TELEGRAM_API_TIMEOUT_SECONDS = 5


def send_telegram_message(chat_id: str, text: str) -> None:
    token = app.config.get('TELEGRAM_BOT_TOKEN')
    if not token:
        logger.warning('Telegram bot token is not configured; message delivery skipped.')
        return

    payload = json.dumps({'chat_id': chat_id, 'text': text}).encode('utf-8')
    request = urllib.request.Request(
        f'https://api.telegram.org/bot{token}/sendMessage',
        data=payload,
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(request, timeout=TELEGRAM_API_TIMEOUT_SECONDS) as response:
            result = json.loads(response.read())
        if not isinstance(result, dict) or result.get('ok') is not True:
            logger.warning('Telegram rejected an outgoing message.')
    except (urllib.error.URLError, TimeoutError, OSError):
        logger.warning('Telegram message delivery failed.')
    except (ValueError, UnicodeDecodeError):
        logger.warning('Telegram returned an invalid message response.')


def notify_scan_completion(schedule: ScanSchedule, status: str) -> None:
    try:
        link = TelegramAccountLink.query.filter_by(
            user_id=schedule.user_id,
            notifications_enabled=True,
        ).first()
    except SQLAlchemyError as exc:
        logger.error(
            'Could not load Telegram notification settings: schedule_id=%s error_type=%s',
            schedule.id,
            type(exc).__name__,
        )
        return
    if not link:
        return
    send_telegram_message(
        link.chat_id,
        f'Scan "{" ".join(schedule.name.split())}" finished with status: {status}. '
        'Open NetScope for details.',
    )


def _format_schedules(user_id: int) -> str:
    schedules = (
        ScanSchedule.query.join(Asset)
        .filter(ScanSchedule.user_id == user_id, Asset.user_id == user_id)
        .order_by(ScanSchedule.id.desc())
        .limit(20)
        .all()
    )
    if not schedules:
        return 'No scan schedules found for your saved assets.'
    rows = [
        f'#{item.id} {" ".join(item.name.split())} · asset #{item.asset_id} · {item.scan_type} · '
        f'every {item.interval_minutes} min · {"enabled" if item.enabled else "paused"}'
        for item in schedules
    ]
    return 'Your scan schedules:\n' + '\n'.join(rows)


def _user_schedule(user: User, schedule_id: int) -> ScanSchedule | None:
    return (
        ScanSchedule.query.join(Asset)
        .filter(
            ScanSchedule.id == schedule_id,
            ScanSchedule.user_id == user.id,
            Asset.user_id == user.id,
        )
        .first()
    )


def _handle_schedule_command(user: User, text: str) -> str:
    from endpoints.schedule_endpoints import (
        MAX_INTERVAL_MINUTES,
        MIN_INTERVAL_MINUTES,
        SUPPORTED_SCAN_TYPES,
        _execute_schedule,
        _validate_schedule_config,
    )

    parts = text.split(maxsplit=4)
    command = parts[0].split('@', 1)[0].lower()
    if command == '/schedules':
        return _format_schedules(user.id)

    if command == '/schedule':
        if len(parts) < 4:
            return 'Usage: /schedule <asset_id> <scan_type> <interval_minutes> [name]'
        try:
            asset_id = int(parts[1])
            interval = int(parts[3])
        except ValueError:
            return 'Asset ID and interval must be whole numbers.'
        scan_type = parts[2].lower()
        if scan_type not in SUPPORTED_SCAN_TYPES:
            return 'Unsupported scan type. Use one of: ' + ', '.join(sorted(SUPPORTED_SCAN_TYPES))
        if not MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
            return (
                f'Interval must be between {MIN_INTERVAL_MINUTES} and '
                f'{MAX_INTERVAL_MINUTES} minutes.'
            )
        asset = Asset.query.filter_by(id=asset_id, user_id=user.id).first()
        if not asset:
            return 'That asset is not one of your saved assets.'
        name = parts[4].strip() if len(parts) == 5 else f'Telegram {scan_type}'
        if (
            not name
            or len(name) > 120
            or any(ord(character) < 32 or ord(character) == 127 for character in name)
        ):
            return 'Schedule name must be between 1 and 120 characters.'
        config = {}
        if scan_type == 'host_discovery' and '/' in asset.target:
            config['network'] = asset.target
        try:
            config = _validate_schedule_config(scan_type, config)
        except (TypeError, ValueError) as exc:
            return f'Invalid schedule configuration: {exc}'
        schedule = ScanSchedule(
            asset_id=asset.id,
            user_id=user.id,
            name=name,
            scan_type=scan_type,
            profile=config.get('profile'),
            config_json=config,
            interval_minutes=interval,
            enabled=True,
            next_run_at=datetime.datetime.now(datetime.UTC)
            + datetime.timedelta(minutes=interval),
        )
        db.session.add(schedule)
        db.session.commit()
        return f'Schedule #{schedule.id} created for saved asset #{asset.id}.'

    if len(parts) != 2:
        return f'Usage: {command} <schedule_id>'
    try:
        schedule_id = int(parts[1])
    except ValueError:
        return 'Schedule ID must be a whole number.'
    schedule = _user_schedule(user, schedule_id)
    if not schedule:
        return 'Schedule not found for your saved assets.'

    if command in ('/pause', '/resume'):
        schedule.enabled = command == '/resume'
        db.session.commit()
        return f'Schedule #{schedule.id} {"resumed" if schedule.enabled else "paused"}.'
    if command == '/delete':
        db.session.delete(schedule)
        db.session.commit()
        return f'Schedule #{schedule_id} deleted.'
    if command == '/run':
        if schedule.last_status == 'running':
            return f'Schedule #{schedule.id} is already running.'
        schedule.last_status = 'running'
        db.session.commit()
        try:
            _payload, status, scan_run_id = _execute_schedule(schedule)
            schedule.last_status = status
            schedule.last_run_at = datetime.datetime.now(datetime.UTC)
            schedule.last_scan_run_id = scan_run_id
            db.session.commit()
            notify_scan_completion(schedule, status)
            return f'Scan for schedule #{schedule.id} finished with status: {status}.'
        except Exception as exc:
            db.session.rollback()
            logger.error(
                'Telegram-triggered scan failed: schedule_id=%s error_type=%s',
                schedule_id,
                type(exc).__name__,
            )
            schedule = _user_schedule(user, schedule_id)
            if schedule:
                schedule.last_status = 'failed'
                schedule.last_run_at = datetime.datetime.now(datetime.UTC)
                db.session.commit()
            return 'The scheduled scan failed. Check NetScope for details.'
    return 'Unknown command. Send /help to see available commands.'


def _link_telegram_account(user_id: int, telegram_user_id: str, chat_id: str, token: str) -> str:
    challenge = TelegramLinkChallenge.query.filter_by(
        token_hash=hashlib.sha256(token.encode('utf-8')).hexdigest(),
        user_id=user_id,
    ).first()
    if not challenge:
        return 'That link code is invalid or has expired. Request a new link from NetScope.'
    expires_at = challenge.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=datetime.UTC)
    if expires_at <= datetime.datetime.now(datetime.UTC):
        db.session.delete(challenge)
        db.session.commit()
        return 'That link code is invalid or has expired. Request a new link from NetScope.'
    if TelegramAccountLink.query.filter_by(user_id=user_id).first():
        return 'This NetScope account already has a Telegram account linked. Unlink it first.'
    if TelegramAccountLink.query.filter(
        (TelegramAccountLink.telegram_user_id == telegram_user_id)
        | (TelegramAccountLink.chat_id == chat_id)
    ).first():
        return 'This Telegram account is already linked to a NetScope account.'

    link = TelegramAccountLink(
        user_id=user_id,
        telegram_user_id=telegram_user_id,
        chat_id=chat_id,
        notifications_enabled=False,
    )
    db.session.add(link)
    db.session.delete(challenge)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return 'This Telegram account may already be linked. Check NetScope and try again.'
    return 'Telegram is now linked to your NetScope account. Scan notifications are off by default.'


def process_telegram_update(update: object) -> None:
    if not isinstance(update, dict):
        return
    message = update.get('message')
    if not isinstance(message, dict):
        return
    chat = message.get('chat')
    sender = message.get('from')
    text = message.get('text')
    if (
        not isinstance(chat, dict)
        or chat.get('type') != 'private'
        or not isinstance(sender, dict)
        or chat.get('id') != sender.get('id')
        or not isinstance(text, str)
        or len(text) > 512
    ):
        return

    chat_id = str(chat['id'])
    telegram_user_id = str(sender['id'])
    parts = text.strip().split(maxsplit=1)
    if not parts:
        return
    command = parts[0].split('@', 1)[0].lower()
    argument = parts[1].strip() if len(parts) > 1 else ''

    if command in ('/start', '/link') and argument:
        challenge = TelegramLinkChallenge.query.filter_by(
            token_hash=hashlib.sha256(argument.encode('utf-8')).hexdigest()
        ).first()
        reply = (
            _link_telegram_account(challenge.user_id, telegram_user_id, chat_id, argument)
            if challenge
            else 'That link code is invalid or has expired. Request a new link from NetScope.'
        )
        send_telegram_message(chat_id, reply)
        return

    link = TelegramAccountLink.query.filter_by(telegram_user_id=telegram_user_id).first()
    if not link or link.chat_id != chat_id:
        send_telegram_message(
            chat_id,
            'Link Telegram from your NetScope account first. Use /help for instructions.',
        )
        return

    user = db.session.get(User, link.user_id)
    if not user:
        send_telegram_message(chat_id, 'The linked NetScope account is no longer available.')
        return
    if command in ('/start', '/help'):
        reply = (
            'NetScope scan bot commands:\n'
            '/schedules\n'
            '/schedule <asset_id> <scan_type> <interval_minutes> [name]\n'
            '/pause <schedule_id>\n'
            '/resume <schedule_id>\n'
            '/run <schedule_id>\n'
            '/delete <schedule_id>'
        )
    else:
        reply = _handle_schedule_command(user, text.strip())
    send_telegram_message(chat_id, reply)
