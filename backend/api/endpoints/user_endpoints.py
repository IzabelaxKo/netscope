import datetime

from config import app, db
from flask import jsonify, request
from models import Asset, AuthorizationRequest, ScanRun
from endpoints.users_endpoints import token_required


# assets:
@app.route('/user/assets/<int:user_id>', methods=['GET'])
@token_required
def user_get_assets(current_user, user_id):
    if current_user.role != 'admin' and user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to view these assets.'}), 403

    assets = Asset.query.filter_by(user_id=user_id).all()
    return jsonify([asset.to_json() for asset in assets]), 200

@app.route('/user/assets', methods=['POST'])
@token_required
def user_create_asset(current_user):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    user_id = data.get('user_id') if current_user.role == 'admin' else current_user.id
    name = data.get('name')
    target = data.get('target')
    asset_type = data.get('asset_type')

    if not user_id or not all(isinstance(value, str) and value.strip() for value in (name, target, asset_type)):
        return jsonify({'error': 'Missing required fields'}), 400

    asset = Asset(
        user_id=user_id,
        name=name.strip(),
        target=target.strip(),
        asset_type=asset_type.strip(),
    )
    db.session.add(asset)
    db.session.commit()

    return jsonify(asset.to_json()), 201

@app.route('/user/assets/<int:asset_id>', methods=['DELETE'])
@token_required
def user_delete_asset(current_user, asset_id):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if current_user.role != 'admin' and asset.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to delete this asset.'}), 403

    db.session.delete(asset)
    db.session.commit()
    return jsonify({'message': 'Asset deleted successfully'}), 200

@app.route('/user/asset_edit/<int:asset_id>', methods=['POST'])
@token_required
def user_edit_asset(current_user, asset_id):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if current_user.role != 'admin' and asset.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to edit this asset.'}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    for key in ('name', 'target', 'asset_type'):
        value = data.get(key)
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                return jsonify({'error': f'{key} must be a non-empty string.'}), 400
            setattr(asset, key, value.strip())

    db.session.commit()
    return jsonify({'message': 'Asset updated successfully'}), 200


# authorization requests:
@app.route('/user/authorization_requests/<int:user_id>', methods=['GET'])
@token_required
def user_get_authorization_requests(current_user, user_id):
    if current_user.role != 'admin' and user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to view these requests.'}), 403

    requests = AuthorizationRequest.query.join(Asset).filter(Asset.user_id == user_id).all()
    return jsonify([req.to_json() for req in requests]), 200

@app.route('/user/authorization_requests', methods=['POST'])
@token_required
def user_create_authorization_request(current_user):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    asset_id = data.get('asset_id')
    document_path = data.get('document_path')
    expires_in_days = data.get('expires_in_days', 30)

    if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
        return jsonify({'error': 'A valid asset_id is required.'}), 400
    if document_path is not None and not isinstance(document_path, str):
        return jsonify({'error': 'document_path must be a string when provided.'}), 400
    normalized_document_path = document_path.strip() if isinstance(document_path, str) else ""
    if (
        isinstance(expires_in_days, bool)
        or not isinstance(expires_in_days, int)
        or not 1 <= expires_in_days <= 365
    ):
        return jsonify({'error': 'expires_in_days must be an integer between 1 and 365.'}), 400

    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if current_user.role != 'admin' and asset.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to request authorization for this asset.'}), 403

    expires_at = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=expires_in_days)
    existing = AuthorizationRequest.query.filter_by(asset_id=asset_id).first()
    if existing:
        existing.document_path = normalized_document_path
        existing.authorized_target = asset.target
        existing.status = 'pending'
        existing.expires_at = expires_at
        db.session.commit()
        return jsonify(existing.to_json()), 200

    auth_request = AuthorizationRequest(
        asset_id=asset_id,
        document_path=normalized_document_path,
        authorized_target=asset.target,
        status='pending',
        expires_at=expires_at
    )
    db.session.add(auth_request)
    db.session.commit()
    return jsonify(auth_request.to_json()), 201

@app.route('/user/authorization_requests/<int:req_id>', methods=['DELETE'])
@token_required
def user_delete_authorization_request(current_user, req_id):
    auth_request = db.session.get(AuthorizationRequest, req_id)
    if not auth_request:
        return jsonify({'error': 'Authorization request not found.'}), 404
    asset = db.session.get(Asset, auth_request.asset_id)
    if current_user.role != 'admin' and (not asset or asset.user_id != current_user.id):
        return jsonify({'error': 'You do not have permission to delete this request.'}), 403

    db.session.delete(auth_request)
    db.session.commit()
    return jsonify({'message': 'Authorization request deleted successfully'}), 200


# scan runs:
@app.route('/user/scan_runs/<int:user_id>', methods=['GET'])
@token_required
def user_get_scan_runs(current_user, user_id):
    if current_user.role != 'admin' and user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to view these scan runs.'}), 403

    scan_runs = (
        ScanRun.query.join(Asset)
        .filter(Asset.user_id == user_id)
        .order_by(ScanRun.id.desc())
        .all()
    )
    status = request.args.get('status')
    scan_type = request.args.get('scan_type')
    asset_id = request.args.get('asset_id')
    search = request.args.get('search', '').strip().lower()
    if status:
        scan_runs = [scan for scan in scan_runs if scan.status.lower() == status.lower()]
    if scan_type:
        scan_runs = [
            scan for scan in scan_runs
            if str((scan.results_json or {}).get('scan_type', '')).lower() == scan_type.lower()
        ]
    if asset_id:
        try:
            parsed_asset_id = int(asset_id)
        except ValueError:
            return jsonify({'error': 'asset_id must be a positive integer.'}), 400
        scan_runs = [scan for scan in scan_runs if scan.asset_id == parsed_asset_id]
    if search:
        filtered = []
        for scan in scan_runs:
            results = scan.results_json or {}
            searchable = ' '.join((
                str(scan.id),
                str(scan.asset_id),
                str(results.get('scan_name') or ''),
                str(results.get('asset_name') or ''),
                str(results.get('raw_target') or results.get('target') or ''),
                str(results.get('scan_type') or ''),
            ))
            if search in searchable.lower():
                filtered.append(scan)
        scan_runs = filtered
    return jsonify([scan_run.to_json() for scan_run in scan_runs]), 200

@app.route('/user/scan_runs', methods=['POST'])
@token_required
def user_create_scan_run(current_user):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    asset_id = data.get('asset_id')

    if isinstance(asset_id, bool) or not isinstance(asset_id, int) or asset_id < 1:
        return jsonify({'error': 'A valid asset_id is required.'}), 400

    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if current_user.role != 'admin' and asset.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to record a scan for this asset.'}), 403

    # If asset is a private page or restricted asset, require active target-bound authorization.
    if asset.asset_type in ['private_page', 'private', 'internal']:
        auth = AuthorizationRequest.query.filter_by(asset_id=asset_id, status='accepted').first()
        if not auth or auth.authorized_target != asset.target:
            return jsonify({'error': 'Authorization required. An administrator must approve this private page before diagnostics can run.'}), 403
        expires_at = auth.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.UTC)
        if expires_at <= datetime.datetime.now(datetime.UTC):
            return jsonify({'error': 'Authorization has expired. Submit a new authorization request.'}), 403

    # Legacy endpoint: returns placeholder scan results; prefer /assets/<id>/* diagnostic routes.
    scan_run = ScanRun(
        asset_id=asset_id,
        user_id=current_user.id,
        status='completed',
        results_json={
            'target': asset.target,
            'asset_name': asset.name,
            'asset_type': asset.asset_type,
            'status': 'Online',
            'latency_ms': 18,
            'open_ports': [80, 443],
            'vulnerabilities_detected': 0,
            'scanned_at': datetime.datetime.now(datetime.UTC).isoformat()
        },
        created_at=datetime.datetime.now(datetime.UTC),
        completed_at=datetime.datetime.now(datetime.UTC)
    )
    db.session.add(scan_run)
    db.session.commit()
    app.logger.info(
        'Scan run recorded: actor_id=%s asset_id=%s scan_run_id=%s',
        current_user.id,
        asset.id,
        scan_run.id,
    )
    return jsonify(scan_run.to_json()), 201

