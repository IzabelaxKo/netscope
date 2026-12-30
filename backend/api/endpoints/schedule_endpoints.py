import datetime
import ipaddress
from urllib.parse import urlparse

from config import app, db
from endpoints.users_endpoints import token_required
from flask import jsonify, request
from models import Asset, AuthorizationRequest, ScanRun, ScanSchedule, User
from sqlalchemy import or_

from engine.dns_lookup import lookup_dns
from engine.full_scan import run_full_scan
from engine.host_checker import HostChecker
from engine.http_checker import SSRFError, check_http
from engine.port_scanner import (
    PUBLIC_SCAN_PORTS,
    _validate_max_workers,
    _validate_ports,
    _validate_timeout,
    resolve_target_address,
    scan_ports,
    target_resolves_publicly,
)
from engine.tls_checker import check_tls

SUPPORTED_SCAN_TYPES = frozenset({
    'full_scan',
    'port_scan',
    'host_check',
    'dns_lookup',
    'http_check',
    'tls_check',
    'host_discovery',
})
FULL_SCAN_PROFILES = frozenset({'quick', 'web', 'deep'})
FULL_SCAN_MODULES = frozenset({
    'host_check',
    'port_scan',
    'dns_lookup',
    'ptr_lookup',
    'http_check',
    'tls_check',
})
MIN_INTERVAL_MINUTES = 1
MAX_INTERVAL_MINUTES = 43200
MAX_SCHEDULES_PER_USER = 25
MAX_DUE_SCHEDULES_PER_BATCH = 10


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _normalize_datetime(value: datetime.datetime) -> datetime.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=datetime.UTC)
    return value


def _active_authorization(asset: Asset) -> AuthorizationRequest | None:
    authorization = AuthorizationRequest.query.filter_by(
        asset_id=asset.id,
        status='accepted',
    ).first()
    if not authorization or authorization.authorized_target != asset.target:
        return None
    expires_at = _normalize_datetime(authorization.expires_at)
    if expires_at <= _utc_now():
        return None
    return authorization


def _can_manage_asset(current_user, asset: Asset) -> bool:
    return current_user.role == 'admin' or asset.user_id == current_user.id


def _extract_target(raw_target: str) -> str:
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError('Asset target is empty or invalid.')
    cleaned = raw_target.strip()
    if '://' not in cleaned:
        return cleaned
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
        raise ValueError(f'Unsupported target URL: {raw_target!r}')
    return parsed.hostname


def _build_http_url(raw_target: str) -> str:
    cleaned = raw_target.strip()
    if '://' in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
            raise ValueError(f'Unsupported target URL: {raw_target!r}')
        if parsed.username is not None or parsed.password is not None:
            raise ValueError('URL override must not contain embedded credentials.')
        return cleaned
    return f'https://{cleaned}/'


def _validate_schedule_config(scan_type: str, raw_config: object) -> dict:
    if not isinstance(raw_config, dict):
        raise ValueError('Schedule config must be a JSON object.')
    config = dict(raw_config)
    allowed_keys = {
        'full_scan': {'profile', 'modules', 'ports', 'probe_ports', 'tls_port', 'url', 'timeout', 'max_workers'},
        'port_scan': {'ports', 'timeout', 'max_workers'},
        'host_check': {'ports', 'timeout'},
        'dns_lookup': {'timeout'},
        'http_check': {'url', 'timeout'},
        'tls_check': {'port', 'timeout'},
        'host_discovery': {'network', 'timeout'},
    }[scan_type]
    disallowed = sorted(set(config) - allowed_keys)
    if disallowed:
        raise ValueError(f"Disallowed schedule fields: {', '.join(disallowed)}.")

    if scan_type in ('full_scan', 'port_scan', 'host_check'):
        key = 'ports' if scan_type != 'host_check' else 'ports'
        if key in config:
            config[key] = _validate_ports(config[key])
    if scan_type == 'full_scan':
        if 'probe_ports' in config:
            config['probe_ports'] = _validate_ports(config['probe_ports'])
        if 'tls_port' in config:
            config['tls_port'] = _validate_ports([config['tls_port']])[0]
        if 'max_workers' in config:
            config['max_workers'] = _validate_max_workers(config['max_workers'])
        profile = config.get('profile')
        modules = config.get('modules')
        if profile is not None:
            if not isinstance(profile, str) or profile.strip().lower() not in FULL_SCAN_PROFILES:
                raise ValueError('Unknown full-scan profile.')
            config['profile'] = profile.strip().lower()
        if modules is not None:
            if isinstance(modules, (str, bytes, bytearray)) or not isinstance(modules, list):
                raise ValueError('Modules must be an array of full-scan module names.')
            unsupported = sorted(set(modules) - FULL_SCAN_MODULES)
            if unsupported:
                raise ValueError(f"Unsupported full-scan modules: {', '.join(unsupported)}.")
            if not modules:
                raise ValueError('Modules must contain at least one module.')
            config['modules'] = modules
        if 'url' in config:
            if not isinstance(config['url'], str) or not config['url'].strip():
                raise ValueError('URL override must be a non-empty string.')
    if scan_type == 'http_check' and 'url' in config:
        if not isinstance(config['url'], str) or not config['url'].strip():
            raise ValueError('URL override must be a non-empty string.')
    if scan_type == 'tls_check' and 'port' in config:
        config['port'] = _validate_ports([config['port']])[0]
    if 'timeout' in config:
        config['timeout'] = _validate_timeout(config['timeout'])
    if scan_type == 'host_discovery' and 'network' in config:
        network = config['network']
        if not isinstance(network, str) or '/' not in network:
            raise ValueError('Network must be an IPv4 CIDR string.')
        try:
            parsed = ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            raise ValueError('Network must be a valid IPv4 CIDR string.') from exc
        if not isinstance(parsed, ipaddress.IPv4Network):
            raise ValueError('Only IPv4 networks are supported.')
        config['network'] = str(parsed)
    return config


def _authorize_scheduled_asset(schedule: ScanSchedule, asset: Asset) -> bool:
    creator = db.session.get(User, schedule.user_id)
    if creator and creator.role == 'admin':
        return True
    if asset.asset_type in ('private_page', 'private', 'internal'):
        return _active_authorization(asset) is not None
    return True


def _execute_schedule(schedule: ScanSchedule) -> tuple[dict, str, int | None]:
    asset = db.session.get(Asset, schedule.asset_id)
    if not asset:
        return {'error': 'The scheduled asset no longer exists.'}, 'failed', None
    if not _authorize_scheduled_asset(schedule, asset):
        return {'error': 'Authorization is missing or expired for this asset.'}, 'failed', None

    config = _validate_schedule_config(schedule.scan_type, schedule.config_json or {})
    target = _extract_target(asset.target)
    is_public = target_resolves_publicly(target)
    allow_public = is_public
    if is_public:
        authorization = _active_authorization(asset)
        creator = db.session.get(User, schedule.user_id)
        if creator and creator.role != 'admin' and authorization is None:
            return {'error': 'Administrator authorization is required for this public target.'}, 'failed', None

    now = _utc_now()
    scan_type = schedule.scan_type
    try:
        if scan_type == 'full_scan':
            profile = config.get('profile')
            if profile:
                profile_modules = {
                    'quick': ('host_check', 'port_scan'),
                    'web': ('host_check', 'port_scan', 'dns_lookup', 'http_check', 'tls_check'),
                    'deep': ('host_check', 'port_scan', 'dns_lookup', 'ptr_lookup', 'http_check', 'tls_check'),
                }
                modules = profile_modules[profile]
            else:
                modules = config.get('modules')
            result = run_full_scan(
                asset.target,
                ports=config.get('ports', (22, 80, 443, 8080)),
                probe_ports=config.get('probe_ports', (80, 443, 22, 8080)),
                tls_port=config.get('tls_port', 443),
                url=config.get('url'),
                timeout=config.get('timeout', 3.0),
                max_workers=config.get('max_workers', 20),
                allow_public=allow_public,
                modules=modules,
            )
        elif scan_type == 'port_scan':
            ports = config.get('ports', [22, 80, 443, 8080])
            unsupported = sorted(set(ports) - PUBLIC_SCAN_PORTS) if is_public else []
            if unsupported:
                raise ValueError('Public scans are limited to TCP ports 22, 80, 443, and 8080.')
            result = scan_ports(
                target,
                ports,
                timeout=config.get('timeout', 1.0),
                max_workers=config.get('max_workers', 20),
                allow_public=allow_public,
            )
        elif scan_type == 'host_check':
            ports = config.get('ports', [80, 443, 22, 8080])
            unsupported = sorted(set(ports) - PUBLIC_SCAN_PORTS) if is_public else []
            if unsupported:
                raise ValueError('Public scans are limited to TCP ports 22, 80, 443, and 8080.')
            connect_target = resolve_target_address(target, allow_public=allow_public)
            checker = HostChecker(ports=ports)
            online, elapsed = checker.check_host_availability(
                connect_target,
                timeout=config.get('timeout', 2.0),
            )
            result = {
                'target': target,
                'resolved_ip': connect_target,
                'online': bool(online),
                'status': 'Online' if online else 'Offline',
                'probe_ports': ports,
                'timeout': config.get('timeout', 2.0),
                'response_time_ms': round(elapsed * 1000.0, 3),
            }
        elif scan_type == 'dns_lookup':
            result = lookup_dns(target, timeout=config.get('timeout', 3.0))
        elif scan_type == 'http_check':
            url = _build_http_url(config.get('url', asset.target))
            result = check_http(url, timeout=config.get('timeout', 5.0))
        elif scan_type == 'tls_check':
            port = config.get('port', 443)
            if is_public and port not in PUBLIC_SCAN_PORTS:
                raise ValueError('Public scans are limited to TCP ports 22, 80, 443, and 8080.')
            result = check_tls(
                target,
                port=port,
                timeout=config.get('timeout', 5.0),
                allow_public=allow_public,
            )
        else:
            from engine.discovery import discover_hosts, discover_page_hosts
            if '/' in asset.target:
                network = config.get('network')
                if not network:
                    raise ValueError('A network is required for host discovery schedules.')
                result = discover_hosts(network, timeout=config.get('timeout', 2.0))
            else:
                result = discover_page_hosts(target, timeout=config.get('timeout', 2.0))
    except (ValueError, SSRFError) as exc:
        result = {'error': str(exc)}

    status = 'failed' if result.get('error') else 'completed'
    payload = {
        'scan_type': scan_type,
        'scan_name': schedule.name,
        'schedule_id': schedule.id,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        'scanned_at': now.isoformat(),
        'scheduled': True,
        **result,
    }
    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=schedule.user_id,
        status=status,
        results_json=payload,
        created_at=now,
        completed_at=_utc_now(),
    )
    db.session.add(scan_run)
    db.session.flush()
    return payload, status, scan_run.id


def process_due_scan_schedules() -> dict:
    now = _utc_now()
    processed = 0
    with app.app_context():
        due_schedules = (
            ScanSchedule.query.filter(
                ScanSchedule.enabled.is_(True),
                ScanSchedule.next_run_at <= now,
                or_(
                    ScanSchedule.last_status.is_(None),
                    ScanSchedule.last_status != 'running',
                ),
            )
            .order_by(ScanSchedule.next_run_at.asc())
            .limit(MAX_DUE_SCHEDULES_PER_BATCH)
            .all()
        )
        for schedule in due_schedules:
            schedule.last_status = 'running'
            db.session.commit()
            app.logger.info(
                'Scheduled scan started: actor_id=%s schedule_id=%s',
                schedule.user_id,
                schedule.id,
            )
            try:
                _payload, status, scan_run_id = _execute_schedule(schedule)
                schedule.last_status = status
                schedule.last_run_at = now
                schedule.last_scan_run_id = scan_run_id
                schedule.next_run_at = now + datetime.timedelta(minutes=schedule.interval_minutes)
                db.session.commit()
                from services.telegram_service import notify_scan_completion
                notify_scan_completion(schedule, status)
                processed += 1
            except Exception as exc:
                schedule.last_status = 'failed'
                schedule.last_run_at = now
                schedule.next_run_at = now + datetime.timedelta(minutes=schedule.interval_minutes)
                db.session.commit()
                app.logger.error(
                    'Scheduled scan failed: schedule_id=%s error_type=%s',
                    schedule.id,
                    type(exc).__name__,
                )
    return {'processed': processed}


def _get_manageable_schedule(current_user, schedule_id: int):
    schedule = db.session.get(ScanSchedule, schedule_id)
    if not schedule:
        return None, (jsonify({'error': 'Schedule not found.'}), 404)
    asset = db.session.get(Asset, schedule.asset_id)
    if not asset or not _can_manage_asset(current_user, asset):
        return None, (jsonify({'error': 'You do not have permission to manage this schedule.'}), 403)
    return schedule, None


@app.route('/assets/<int:asset_id>/scan_schedules', methods=['GET'])
@token_required
def list_asset_scan_schedules(current_user, asset_id: int):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if not _can_manage_asset(current_user, asset):
        return jsonify({'error': 'You do not have permission to view this asset.'}), 403
    schedules = ScanSchedule.query.filter_by(asset_id=asset_id).order_by(ScanSchedule.id.desc()).all()
    return jsonify([schedule.to_json() for schedule in schedules]), 200


@app.route('/assets/<int:asset_id>/scan_schedules', methods=['POST'])
@token_required
def create_scan_schedule(current_user, asset_id: int):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if not _can_manage_asset(current_user, asset):
        return jsonify({'error': 'You do not have permission to schedule this asset.'}), 403
    if (
        ScanSchedule.query.filter_by(user_id=current_user.id).count()
        >= MAX_SCHEDULES_PER_USER
    ):
        return (
            jsonify({
                'error': (
                    f'A user may have at most {MAX_SCHEDULES_PER_USER} scan schedules.'
                )
            }),
            409,
        )

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400
    name = data.get('name')
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
        return jsonify({'error': 'Schedule name must be between 1 and 120 characters.'}), 400
    scan_type = data.get('scan_type')
    if scan_type not in SUPPORTED_SCAN_TYPES:
        return jsonify({'error': 'Unsupported scan type.'}), 400
    interval = data.get('interval_minutes')
    if isinstance(interval, bool) or not isinstance(interval, int):
        return jsonify({'error': 'interval_minutes must be a whole number.'}), 400
    if not MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
        return jsonify({'error': f'interval_minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}.'}), 400
    try:
        config = _validate_schedule_config(scan_type, data.get('config', {}))
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    enabled = data.get('enabled', True)
    if not isinstance(enabled, bool):
        return jsonify({'error': 'enabled must be a boolean.'}), 400

    now = _utc_now()
    schedule = ScanSchedule(
        asset_id=asset.id,
        user_id=current_user.id,
        name=name.strip(),
        scan_type=scan_type,
        profile=config.get('profile'),
        config_json=config,
        interval_minutes=interval,
        enabled=enabled,
        next_run_at=now + datetime.timedelta(minutes=interval),
        last_status=None,
    )
    db.session.add(schedule)
    db.session.commit()
    app.logger.info(
        'Scan schedule created: actor_id=%s schedule_id=%s',
        current_user.id,
        schedule.id,
    )
    return jsonify(schedule.to_json()), 201


@app.route('/scan_schedules/<int:schedule_id>', methods=['PATCH'])
@token_required
def update_scan_schedule(current_user, schedule_id: int):
    schedule, error = _get_manageable_schedule(current_user, schedule_id)
    if error:
        return error
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400
    if 'name' in data:
        name = data['name']
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
            return jsonify({'error': 'Schedule name must be between 1 and 120 characters.'}), 400
        schedule.name = name.strip()
    if 'enabled' in data:
        if not isinstance(data['enabled'], bool):
            return jsonify({'error': 'enabled must be a boolean.'}), 400
        schedule.enabled = data['enabled']
    if 'interval_minutes' in data:
        interval = data['interval_minutes']
        if isinstance(interval, bool) or not isinstance(interval, int):
            return jsonify({'error': 'interval_minutes must be a whole number.'}), 400
        if not MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
            return jsonify({'error': f'interval_minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}.'}), 400
        schedule.interval_minutes = interval
        if not schedule.next_run_at or schedule.next_run_at <= _utc_now():
            schedule.next_run_at = _utc_now() + datetime.timedelta(minutes=interval)
    db.session.commit()
    return jsonify(schedule.to_json()), 200


@app.route('/scan_schedules/<int:schedule_id>', methods=['DELETE'])
@token_required
def delete_scan_schedule(current_user, schedule_id: int):
    schedule, error = _get_manageable_schedule(current_user, schedule_id)
    if error:
        return error
    db.session.delete(schedule)
    db.session.commit()
    return jsonify({'message': 'Schedule deleted.'}), 200


@app.route('/scan_schedules/<int:schedule_id>/run', methods=['POST'])
@token_required
def run_scan_schedule(current_user, schedule_id: int):
    schedule, error = _get_manageable_schedule(current_user, schedule_id)
    if error:
        return error
    if schedule.last_status == 'running':
        return jsonify({'error': 'This schedule is already running.'}), 409
    schedule.last_status = 'running'
    db.session.commit()
    app.logger.info(
        'Scheduled scan started: actor_id=%s schedule_id=%s',
        current_user.id,
        schedule.id,
    )
    try:
        payload, status, scan_run_id = _execute_schedule(schedule)
        schedule.last_status = status
        schedule.last_run_at = _utc_now()
        schedule.last_scan_run_id = scan_run_id
        db.session.commit()
        from services.telegram_service import notify_scan_completion
        notify_scan_completion(schedule, status)
        return jsonify({'schedule': schedule.to_json(), 'result': payload}), 200
    except Exception as exc:
        schedule.last_status = 'failed'
        schedule.last_run_at = _utc_now()
        db.session.commit()
        app.logger.error(
            'Manual scheduled scan failed: schedule_id=%s error_type=%s',
            schedule.id,
            type(exc).__name__,
        )
        return jsonify({'error': 'Scheduled scan failed.'}), 500


@app.route('/scan_schedules/process_due', methods=['POST'])
@token_required
def process_due_scan_schedules_endpoint(current_user):
    if current_user.role != 'admin':
        return jsonify({'error': 'Administrator access is required.'}), 403
    return jsonify(process_due_scan_schedules()), 200
