import datetime
from functools import wraps

from config import app, db
from flask import g, jsonify, request
from models import Asset, AuthorizationRequest, ScanRun, User
from endpoints.users_endpoints import token_required


def admin_required(f):
    @wraps(f)
    def check_admin(current_user, *args, **kwargs):
        if current_user.role != 'admin':
            return jsonify({'error': 'Administrator access is required.'}), 403
        return f(*args, **kwargs)

    return token_required(check_admin)


# ADMIN ONLY ENDPOINTS - CHECKS WHETHER ADMIN IS TRYING TO GET ACCESS
# admin can :
# edit, browse, delete users, 
# edit, browse, deleteassets, 
# accept or not authorization requests(if not accepted, the request is deleted, else its held in the db with status accepted), 
# scan runs - browse

# users:
@app.route('/admin/users', methods=['GET'])
@admin_required
def admin_get_users():
    users = User.query.all()
    return jsonify([user.to_json() for user in users]), 200

@app.route('/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def admin_delete_user(user_id):
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({'error': 'User not found.'}), 404
    db.session.delete(user)
    db.session.commit()
    app.logger.warning(
        'Administrator deleted user: actor_id=%s target_user_id=%s',
        g.authenticated_user_id,
        user_id,
    )
    return jsonify({'message': 'User deleted'}), 200

_ALLOWED_USER_EDIT_FIELDS = frozenset({'email', 'role'})
_ALLOWED_ASSET_EDIT_FIELDS = frozenset({'name', 'target', 'asset_type', 'user_id'})
_ALLOWED_ROLES = frozenset({'user', 'admin'})


@app.route('/admin/user_edit/<int:user_id>', methods=['POST'])
@admin_required
def admin_edit_user(user_id):
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({'error': 'User not found.'}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    disallowed = sorted(set(data.keys()) - _ALLOWED_USER_EDIT_FIELDS)
    if disallowed:
        return jsonify({'error': f"Disallowed fields: {', '.join(disallowed)}"}), 400

    if 'email' in data:
        email = data['email']
        if (
            not isinstance(email, str)
            or not email.strip()
            or len(email.strip()) > 120
            or email.strip().count('@') != 1
            or any(c.isspace() for c in email.strip())
        ):
            return jsonify({'error': 'A valid email address is required.'}), 400
        user.email = email.strip()

    if 'role' in data:
        role = data['role']
        if role not in _ALLOWED_ROLES:
            return jsonify({'error': "role must be either 'user' or 'admin'."}), 400
        user.role = role

    db.session.commit()
    app.logger.info(
        'Administrator updated user: actor_id=%s target_user_id=%s fields=%s',
        g.authenticated_user_id,
        user.id,
        ','.join(sorted(data)),
    )
    return jsonify({'message': 'User updated'}), 200


#assets:
@app.route('/admin/assets', methods=['GET'])
@admin_required
def admin_get_assets():
    assets = Asset.query.all()
    return jsonify([asset.to_json() for asset in assets]), 200

@app.route('/admin/assets/<int:asset_id>', methods=['DELETE'])
@admin_required
def admin_delete_asset(asset_id):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    db.session.delete(asset)
    db.session.commit()
    app.logger.warning(
        'Administrator deleted asset: actor_id=%s asset_id=%s',
        g.authenticated_user_id,
        asset_id,
    )
    return jsonify({'message': 'Asset deleted'}), 200

@app.route('/admin/asset_edit/<int:asset_id>', methods=['POST'])
@admin_required
def admin_edit_asset(asset_id):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    disallowed = sorted(set(data.keys()) - _ALLOWED_ASSET_EDIT_FIELDS)
    if disallowed:
        return jsonify({'error': f"Disallowed fields: {', '.join(disallowed)}"}), 400

    for key in ('name', 'target', 'asset_type'):
        if key in data:
            value = data[key]
            if not isinstance(value, str) or not value.strip():
                return jsonify({'error': f'{key} must be a non-empty string.'}), 400
            setattr(asset, key, value.strip())

    if 'user_id' in data:
        new_user_id = data['user_id']
        if isinstance(new_user_id, bool) or not isinstance(new_user_id, int) or new_user_id < 1:
            return jsonify({'error': 'user_id must be a positive integer.'}), 400
        asset.user_id = new_user_id

    db.session.commit()
    app.logger.info(
        'Administrator updated asset: actor_id=%s asset_id=%s fields=%s',
        g.authenticated_user_id,
        asset.id,
        ','.join(sorted(data)),
    )
    return jsonify({'message': 'Asset updated'}), 200

# authorization requests:
@app.route('/admin/authorization_requests', methods=['GET'])
@admin_required
def admin_get_authorization_requests():
    requests = AuthorizationRequest.query.all()
    return jsonify([request.to_json() for request in requests]), 200

@app.route('/admin/authorization_requests/<int:request_id>', methods=['POST'])
@admin_required
def admin_update_authorization_request(request_id):
    auth_request = db.session.get(AuthorizationRequest, request_id)
    if not auth_request:
        return jsonify({'error': 'Authorization request not found.'}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    status = data.get('status')
    if status not in ('accepted', 'rejected'):
        return jsonify({'error': "status must be either 'accepted' or 'rejected'."}), 400

    if status == 'accepted':
        asset = db.session.get(Asset, auth_request.asset_id)
        if not asset:
            return (
                jsonify({'error': 'The asset for this authorization request no longer exists.'}),
                409,
            )
        if auth_request.authorized_target is None:
            auth_request.authorized_target = asset.target
        elif auth_request.authorized_target != asset.target:
            return jsonify({
                'error': 'The asset target changed after the request. Ask its owner to submit a new request.'
            }), 409
        expires_at = auth_request.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.UTC)
        if expires_at <= datetime.datetime.now(datetime.UTC):
            return jsonify({'error': 'This authorization request has expired.'}), 409

    auth_request.status = status
    if status == 'rejected':
        db.session.delete(auth_request)
    db.session.commit()
    app.logger.info(
        'Administrator reviewed authorization: actor_id=%s request_id=%s decision=%s',
        g.authenticated_user_id,
        request_id,
        status,
    )

    return jsonify(auth_request.to_json()), 200


# scan runs:
@app.route('/admin/scan_runs', methods=['GET'])
@admin_required
def admin_get_scan_runs():
    scan_runs = ScanRun.query.order_by(ScanRun.id.desc()).all()

    status = request.args.get('status')
    scan_type = request.args.get('scan_type')
    asset_id = request.args.get('asset_id')
    user_id = request.args.get('user_id')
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
    if user_id:
        try:
            parsed_user_id = int(user_id)
        except ValueError:
            return jsonify({'error': 'user_id must be a positive integer.'}), 400
        scan_runs = [scan for scan in scan_runs if scan.user_id == parsed_user_id]
    if search:
        filtered = []
        for scan in scan_runs:
            results = scan.results_json or {}
            searchable = ' '.join((
                str(scan.id),
                str(scan.asset_id),
                str(scan.user_id),
                str(results.get('scan_name') or ''),
                str(results.get('asset_name') or ''),
                str(results.get('raw_target') or results.get('target') or ''),
                str(results.get('scan_type') or ''),
            ))
            if search in searchable.lower():
                filtered.append(scan)
        scan_runs = filtered

    return jsonify([scan_run.to_json() for scan_run in scan_runs]), 200