import datetime
import ipaddress
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

from config import app, db
from enpoints.users_endpoints import token_required
from flask import jsonify, request
from models import Asset, AuthorizationRequest, ScanRun
from sqlalchemy.orm.attributes import flag_modified

_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_BACKEND_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, '..', '..'))
_ENGINE_DIR = os.path.join(_BACKEND_DIR, 'engine')

for _engine_path in (_BACKEND_DIR, _ENGINE_DIR):
    if _engine_path not in sys.path:
        sys.path.insert(0, _engine_path)

from engine.dns_lookup import lookup_dns
from engine.full_scan import run_full_scan
from engine.host_checker import HostChecker
from engine.http_checker import check_http
from engine.port_scanner import (
    PUBLIC_SCAN_PORTS,
    PublicTargetNotAllowed,
    _validate_max_workers,
    _validate_ports,
    _validate_target,
    _validate_timeout,
    resolve_target_address,
    scan_ports,
    target_resolves_publicly,
)
from engine.tls_checker import check_tls

DEFAULT_PORT_SCAN_PORTS = [22, 80, 443, 8080]
DEFAULT_HOST_CHECK_PORTS = [80, 443, 22, 8080]
MAX_SCAN_NAME_LENGTH = 120
FULL_SCAN_MODULES = (
    "port_scan",
    "host_check",
    "dns_lookup",
    "http_check",
    "tls_check",
    "host_discovery",
)


def _validate_scan_name(raw_name) -> str | None:
    """Validate an optional user-supplied scan name."""
    if raw_name is None:
        return None
    if not isinstance(raw_name, str):
        raise TypeError('Scan name must be a string.')
    cleaned = raw_name.strip()
    if len(cleaned) > MAX_SCAN_NAME_LENGTH:
        raise ValueError(f'Scan name must be at most {MAX_SCAN_NAME_LENGTH} characters.')
    return cleaned or None


def _extract_scannable_target(raw_target: str) -> str:
    """Extract an IP or hostname from an asset target, supporting http/https URLs."""
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError('Asset target is empty or invalid.')

    cleaned = raw_target.strip()
    if '://' in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
            raise ValueError(f'Unsupported target URL: {raw_target!r}')
        return parsed.hostname

    return cleaned


def _build_http_url(raw_target: str) -> str:
    """Build a fully-qualified HTTP(S) URL from an asset target."""
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError('Asset target is empty or invalid.')

    cleaned = raw_target.strip()
    if '://' in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
            raise ValueError(f'Unsupported target URL: {raw_target!r}')
        return cleaned

    return f'https://{cleaned}/'


def _authorize_asset_scan(current_user, asset: Asset):
    """Ensure the caller is permitted to run diagnostics on the target asset."""
    if current_user.role != 'admin':
        if asset.user_id != current_user.id:
            return jsonify({'error': 'You do not have permission to diagnose this asset.'}), 403

        if asset.asset_type in ('private_page', 'private', 'internal'):
            if not _get_active_asset_authorization(asset):
                return (
                    jsonify(
                        {
                            'error': (
                                'Authorization required. An administrator must approve '
                                'this private asset before diagnostics can run.'
                            )
                        }
                    ),
                    403,
                )

    return None


def _get_active_asset_authorization(asset: Asset) -> AuthorizationRequest | None:
    """Return an unexpired admin approval bound to this asset's current target."""
    authorization = AuthorizationRequest.query.filter_by(
        asset_id=asset.id,
        status='accepted',
    ).first()
    if not authorization or authorization.authorized_target != asset.target:
        return None

    expires_at = authorization.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=datetime.UTC)
    if expires_at <= datetime.datetime.now(datetime.UTC):
        return None

    return authorization


def _authorize_public_target_scan(
    current_user,
    asset: Asset,
    target: str,
) -> tuple[bool, Any | None]:
    """Require an active per-asset approval before a user scans public targets."""
    is_public = target_resolves_publicly(target)
    if (
        is_public
        and current_user.role != 'admin'
        and not _get_active_asset_authorization(asset)
    ):
        return is_public, (
            jsonify({
                'error': (
                    'Administrator authorization is required to scan a public target. '
                    'Submit an authorization request for this asset first.'
                )
            }),
            403,
        )
    return is_public, None


def _validate_public_ports(ports: list[int], is_public: bool) -> None:
    if is_public and not set(ports).issubset(PUBLIC_SCAN_PORTS):
        raise ValueError(
            'Public scans are limited to TCP ports 22, 80, 443, and 8080.'
        )


@app.route('/assets/<int:asset_id>/port_scan', methods=['POST'])
@token_required
def run_asset_port_scan(current_user, asset_id: int):
    """Run a TCP port scan against an asset using network_engine.port_scanner."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    ports = data.get('ports', DEFAULT_PORT_SCAN_PORTS)
    timeout = data.get('timeout', 1.0)
    max_workers = data.get('max_workers', 20)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        scannable_target = _extract_scannable_target(asset.target)
        is_public, public_auth_error = _authorize_public_target_scan(
            current_user,
            asset,
            scannable_target,
        )
        if public_auth_error:
            return public_auth_error
        scan_result = scan_ports(
            scannable_target,
            ports,
            timeout=timeout,
            max_workers=max_workers,
            allow_public=is_public,
        )
    except PublicTargetNotAllowed as exc:
        return jsonify({'error': str(exc)}), 403
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'port_scan',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        'scanned_at': now.isoformat(),
        **scan_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if scan_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/host_check', methods=['POST'])
@token_required
def run_asset_host_check(current_user, asset_id: int):
    """Check host availability for an asset using backend.engine.host_checker."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    ports = data.get('ports', DEFAULT_HOST_CHECK_PORTS)
    timeout = data.get('timeout', 2.0)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        scannable_target = _extract_scannable_target(asset.target)
        is_public, public_auth_error = _authorize_public_target_scan(
            current_user,
            asset,
            scannable_target,
        )
        if public_auth_error:
            return public_auth_error
        normalized_target, _ = _validate_target(scannable_target)
        validated_ports = _validate_ports(ports)
        _validate_public_ports(validated_ports, is_public)
        connect_target = resolve_target_address(
            normalized_target,
            allow_public=is_public,
        )
        validated_timeout = _validate_timeout(timeout)
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    checker = HostChecker(ports=validated_ports)
    is_online, elapsed_seconds = checker.check_host_availability(
        connect_target,
        timeout=validated_timeout,
    )

    results_payload = {
        'scan_type': 'host_check',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        'target': normalized_target,
        **({'resolved_ip': connect_target} if is_public else {}),
        'online': bool(is_online),
        'status': 'Online' if is_online else 'Offline',
        'probe_ports': validated_ports,
        'timeout': validated_timeout,
        'response_time_ms': round(elapsed_seconds * 1000.0, 3),
        'checked_at': now.isoformat(),
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/dns_lookup', methods=['POST'])
@token_required
def run_asset_dns_lookup(current_user, asset_id: int):
    """Resolve DNS records for an asset using backend.engine.dns_lookup."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}
    timeout = data.get('timeout', 3.0)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        scannable_target = _extract_scannable_target(asset.target)
        lookup_result = lookup_dns(scannable_target, timeout=timeout)
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'dns_lookup',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        **lookup_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if lookup_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/http_check', methods=['POST'])
@token_required
def run_asset_http_check(current_user, asset_id: int):
    """Check an HTTP/HTTPS endpoint for an asset using backend.engine.http_checker."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    timeout = data.get('timeout', 5.0)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        target_url = _build_http_url(data.get('url') or asset.target)
        check_result = check_http(target_url, timeout=timeout)
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'http_check',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        **check_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if check_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/tls_check', methods=['POST'])
@token_required
def run_asset_tls_check(current_user, asset_id: int):
    """Check TLS certificate for an asset using backend.engine.tls_checker."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    port = data.get('port', 443)
    timeout = data.get('timeout', 5.0)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        hostname = _extract_scannable_target(asset.target)
        check_result = check_tls(hostname, port=port, timeout=timeout)
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'tls_check',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        **check_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if check_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/host_discovery', methods=['POST'])
@token_required
def run_asset_host_discovery(current_user, asset_id: int):
    """Discover live hosts on a local IPv4 subnet using backend.engine.discovery."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    timeout = data.get('timeout', 2.0)

    try:
        from engine.discovery import discover_hosts
    except ImportError:
        return (
            jsonify(
                {
                    'error': (
                        'Host discovery is unavailable because the Scapy library is not '
                        'installed on the server.'
                    )
                }
            ),
            503,
        )

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        network = data.get('network') or asset.target
        discovery_result = discover_hosts(network, timeout=timeout)
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'host_discovery',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        **discovery_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if discovery_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/assets/<int:asset_id>/full_scan', methods=['POST'])
@token_required
def run_asset_full_scan(current_user, asset_id: int):
    """Run all applicable diagnostic modules against an asset."""
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404

    auth_error = _authorize_asset_scan(current_user, asset)
    if auth_error:
        return auth_error

    raw_data = request.get_json(silent=True)
    if request.data and raw_data is None:
        return jsonify({'error': 'Request body must be valid JSON.'}), 400
    data = raw_data if isinstance(raw_data, dict) else {}

    ports = data.get('ports', DEFAULT_PORT_SCAN_PORTS)
    probe_ports = data.get('probe_ports', DEFAULT_HOST_CHECK_PORTS)
    tls_port = data.get('tls_port', 443)
    url = data.get('url')
    network = data.get('network')
    timeout = data.get('timeout', 3.0)
    max_workers = data.get('max_workers', 20)

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        scannable_target = _extract_scannable_target(asset.target)
        is_public, public_auth_error = _authorize_public_target_scan(
            current_user,
            asset,
            scannable_target,
        )
        if public_auth_error:
            return public_auth_error
        validated_ports = _validate_ports(ports)
        validated_probe_ports = _validate_ports(probe_ports)
        _validate_public_ports(validated_ports, is_public)
        _validate_public_ports(validated_probe_ports, is_public)
        full_result = run_full_scan(
            asset.target,
            ports=validated_ports,
            probe_ports=validated_probe_ports,
            tls_port=tls_port,
            url=url,
            network=network,
            timeout=timeout,
            max_workers=max_workers,
        )
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'full_scan',
        'scan_name': scan_name,
        'asset_id': asset.id,
        'asset_name': asset.name,
        'asset_type': asset.asset_type,
        'raw_target': asset.target,
        'scanned_at': now.isoformat(),
        **full_result,
    }

    scan_run = ScanRun(
        asset_id=asset.id,
        user_id=current_user.id,
        status='failed' if full_result.get('error') else 'completed',
        results_json=results_payload,
        created_at=now,
        completed_at=datetime.datetime.now(datetime.UTC),
    )
    db.session.add(scan_run)
    db.session.commit()

    return jsonify({'scan_run': scan_run.to_json(), 'result': results_payload}), 200


@app.route('/scan_runs/<int:scan_id>/name', methods=['POST', 'PATCH'])
@token_required
def rename_scan_run(current_user, scan_id: int):
    """Assign or update a custom name for a scan run."""
    scan_run = db.session.get(ScanRun, scan_id)
    if not scan_run:
        return jsonify({'error': 'Scan run not found.'}), 404

    if current_user.role != 'admin' and scan_run.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to rename this scan run.'}), 403

    raw_data = request.get_json(silent=True)
    if not isinstance(raw_data, dict) or 'name' not in raw_data:
        return jsonify({'error': 'A JSON object with a "name" field is required.'}), 400

    try:
        cleaned_name = _validate_scan_name(raw_data.get('name'))
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    updated_results = dict(scan_run.results_json) if isinstance(scan_run.results_json, dict) else {}
    if cleaned_name is None:
        updated_results.pop('scan_name', None)
    else:
        updated_results['scan_name'] = cleaned_name

    scan_run.results_json = updated_results
    flag_modified(scan_run, 'results_json')
    db.session.commit()

    return jsonify(scan_run.to_json()), 200
