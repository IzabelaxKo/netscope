from config import app, db
from endpoints.users_endpoints import token_required
from flask import jsonify, request
from models import Asset


@app.route('/assets', methods=['POST'])
@token_required
def create_asset(current_user):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    user_id = data.get('user_id') if current_user.role == 'admin' else current_user.id
    name = data.get('name')
    target = data.get('target')
    asset_type = data.get('asset_type')

    if not user_id or not all(
        isinstance(value, str) and value.strip() for value in (name, target, asset_type)
    ):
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


@app.route('/assets', methods=['GET'])
@token_required
def get_assets(current_user):
    if current_user.role != 'admin':
        return jsonify({'error': 'Administrator access is required.'}), 403
    assets = Asset.query.all()
    return jsonify([asset.to_json() for asset in assets]), 200


@app.route('/assets/<int:user_id>', methods=['GET'])
@token_required
def get_assets_by_user(current_user, user_id):
    if current_user.role != 'admin' and user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to view these assets.'}), 403
    assets = Asset.query.filter_by(user_id=user_id).all()
    return jsonify([asset.to_json() for asset in assets]), 200


@app.route('/assets/<int:asset_id>', methods=['DELETE'])
@token_required
def delete_asset(current_user, asset_id):
    asset = db.session.get(Asset, asset_id)
    if not asset:
        return jsonify({'error': 'Asset not found.'}), 404
    if current_user.role != 'admin' and asset.user_id != current_user.id:
        return jsonify({'error': 'You do not have permission to delete this asset.'}), 403
    db.session.delete(asset)
    db.session.commit()
    return jsonify({'message': 'Asset deleted successfully'}), 200


@app.route('/asset_edit/<int:asset_id>', methods=['POST'])
@token_required
def edit_asset(current_user, asset_id):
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

    return jsonify(asset.to_json()), 200
