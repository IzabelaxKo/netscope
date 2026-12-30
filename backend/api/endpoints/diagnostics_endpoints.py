import datetime
import ipaddress
import os
import sys
from typing import Any
from urllib.parse import urlparse

from config import app, db
from endpoints.users_endpoints import token_required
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
FULL_SCAN_PROFILES = {
    'quick': frozenset({'host_check', 'port_scan'}),
    'web': frozenset({'host_check', 'port_scan', 'dns_lookup', 'http_check', 'tls_check'}),
    'deep': frozenset({
        'host_check',
        'port_scan',
        'dns_lookup',
        'ptr_lookup',
        'http_check',
        'tls_check',
    }),
}
FULL_SCAN_MODULES = frozenset({
    'host_check',
    'port_scan',
    'dns_lookup',
    'ptr_lookup',
    'http_check',
    'tls_check',
})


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


def _normalize_url_host(hostname: str) -> str:
    """Normalize a hostname or IP literal for origin comparison."""
    cleaned = hostname.strip().rstrip('.').lower()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return cleaned


def _validate_http_url_override(raw_url: Any, asset_target: str) -> str:
    """Ensure an optional HTTP URL override stays bound to the asset's target."""
    if raw_url is None:
        return _build_http_url(asset_target)
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError('URL override must be a non-empty string.')

    override_url = _build_http_url(raw_url)
    parsed_override = urlparse(override_url)
    if parsed_override.username is not None or parsed_override.password is not None:
        raise ValueError('URL override must not contain embedded credentials.')

    override_scheme = parsed_override.scheme.lower()
    override_host = _normalize_url_host(parsed_override.hostname or '')
    override_port = parsed_override.port or (80 if override_scheme == 'http' else 443)

    asset_cleaned = asset_target.strip()
    asset_url = _build_http_url(asset_cleaned)
    parsed_asset = urlparse(asset_url)
    asset_scheme = parsed_asset.scheme.lower()
    asset_host = _normalize_url_host(parsed_asset.hostname or '')
    asset_port = parsed_asset.port or (80 if asset_scheme == 'http' else 443)

    if override_host != asset_host:
        raise ValueError('URL override hostname must match the asset target.')

    if '://' in asset_cleaned:
        if override_scheme != asset_scheme or override_port != asset_port:
            raise ValueError('URL override scheme and port must match the asset target.')
    else:
        default_port = 80 if override_scheme == 'http' else 443
        if override_port != default_port:
            raise ValueError(
                f'URL override port must be the default port ({default_port}) for {override_scheme}.'
            )

    return override_url


def _validate_discovery_network_override(override_network: Any, asset_target: str) -> str:
    """Ensure an optional discovery network override matches or is a subnet of asset.target."""
    if override_network is None:
        return asset_target
    if not isinstance(override_network, str) or not override_network.strip():
        raise ValueError('Network override must be a non-empty IPv4 CIDR string.')

    cleaned_override = override_network.strip()
    if '/' not in cleaned_override:
        raise ValueError('Network override must include a CIDR prefix length.')

    requested_net = ipaddress.ip_network(cleaned_override, strict=False)
    asset_net = ipaddress.ip_network(asset_target.strip(), strict=False)
    if not (
        isinstance(requested_net, ipaddress.IPv4Network)
        and isinstance(asset_net, ipaddress.IPv4Network)
    ):
        raise ValueError('Only IPv4 networks are supported for host discovery overrides.')

    if not requested_net.subnet_of(asset_net):
        raise ValueError('Network override must match or be a subnet of the asset target.')

    return str(requested_net)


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

    app.logger.info(
        'Diagnostic requested: user_id=%s asset_id=%s',
        current_user.id,
        asset.id,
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
        validated_ports = _validate_ports(ports)
        _validate_public_ports(validated_ports, is_public)
        scan_result = scan_ports(
            scannable_target,
            validated_ports,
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
        target_url = _validate_http_url_override(data.get('url'), asset.target)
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
        is_public, public_auth_error = _authorize_public_target_scan(
            current_user,
            asset,
            hostname,
        )
        if public_auth_error:
            return public_auth_error
        validated_port = _validate_ports([port])[0]
        _validate_public_ports([validated_port], is_public)
        check_result = check_tls(
            hostname,
            port=validated_port,
            timeout=timeout,
            allow_public=is_public,
        )
    except PublicTargetNotAllowed as exc:
        return jsonify({'error': str(exc)}), 403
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
    """Discover hosts for a page/domain via DNS, or scan a local IPv4 CIDR subnet via ARP."""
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
    raw_network = data.get('network')
    asset_is_cidr = '://' not in asset.target.strip() and '/' in asset.target.strip()

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        if raw_network is not None or asset_is_cidr:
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
            network = _validate_discovery_network_override(raw_network, asset.target)
            discovery_result = discover_hosts(network, timeout=timeout)
        else:
            from engine.discovery import discover_page_hosts

            scannable_target = _extract_scannable_target(asset.target)
            discovery_result = discover_page_hosts(scannable_target, timeout=timeout)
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
    timeout = data.get('timeout', 3.0)
    max_workers = data.get('max_workers', 20)
    profile = data.get('profile')
    requested_modules = data.get('modules')

    if data.get('network') is not None:
        return (
            jsonify(
                {
                    'error': (
                        'Local subnet scans are not included in full page scan; '
                        'use /host_discovery instead.'
                    )
                }
            ),
            400,
        )

    try:
        scan_name = _validate_scan_name(data.get('scan_name'))
        if profile is not None:
            if not isinstance(profile, str):
                raise ValueError('Profile must be a string.')
            profile = profile.strip().lower()
            if profile not in FULL_SCAN_PROFILES:
                raise ValueError(
                    f"Unknown profile. Choose one of: {', '.join(sorted(FULL_SCAN_PROFILES))}."
                )
        if requested_modules is not None:
            if isinstance(requested_modules, (str, bytes, bytearray)):
                raise ValueError('Modules must be an array of full-scan module names.')
            if not isinstance(requested_modules, list):
                raise ValueError('Modules must be an array of full-scan module names.')
            if not requested_modules:
                raise ValueError('Modules must contain at least one module.')
            unsupported = sorted(set(requested_modules) - FULL_SCAN_MODULES)
            if unsupported:
                raise ValueError(
                    f"Unsupported full-scan modules: {', '.join(unsupported)}."
                )
            selected_modules = requested_modules
        elif profile is not None:
            selected_modules = sorted(FULL_SCAN_PROFILES[profile])
        else:
            selected_modules = sorted(FULL_SCAN_MODULES)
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
        validated_tls_port = _validate_ports([tls_port])[0]
        _validate_public_ports(validated_ports, is_public)
        _validate_public_ports(validated_probe_ports, is_public)
        _validate_public_ports([validated_tls_port], is_public)
        full_result = run_full_scan(
            asset.target,
            ports=validated_ports,
            probe_ports=validated_probe_ports,
            tls_port=validated_tls_port,
            url=url,
            timeout=timeout,
            max_workers=max_workers,
            allow_public=is_public,
            modules=selected_modules,
        )
    except PublicTargetNotAllowed as exc:
        return jsonify({'error': str(exc)}), 403
    except (TypeError, ValueError) as exc:
        return jsonify({'error': str(exc)}), 400

    now = datetime.datetime.now(datetime.UTC)
    results_payload = {
        'scan_type': 'full_scan',
        'scan_name': scan_name,
        'profile': profile,
        'modules': selected_modules,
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
