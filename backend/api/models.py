from config import db
from sqlalchemy import Column, Integer, String, UniqueConstraint


class User(db.Model):
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True)
    email = Column(String(120), unique=True, nullable=False)
    passw_hash = Column(String(128), nullable=False)
    role = Column(String(20), nullable=False, default='user')
    created_at = Column(db.DateTime, default=db.func.current_timestamp())

    assets = db.relationship('Asset', backref='owner', cascade='all, delete-orphan')
    scan_runs = db.relationship('ScanRun', backref='user', cascade='all, delete-orphan')
    telegram_link = db.relationship(
        'TelegramAccountLink',
        backref='user',
        cascade='all, delete-orphan',
        uselist=False,
    )
    telegram_link_challenges = db.relationship(
        'TelegramLinkChallenge',
        backref='user',
        cascade='all, delete-orphan',
    )

    def __repr__(self):
        return f'<User {self.email}>'

    def to_json(self):
        return {
            'id': self.id,
            'email': self.email,
            'role': self.role
        }

class Asset(db.Model):
    __tablename__ = 'assets'
    __table_args__ = (UniqueConstraint('user_id', 'name', name='uq_assets_user_name'),)

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, db.ForeignKey('users.id'), nullable=False)
    name = Column(String(120), nullable=False)
    target = Column(String(120), nullable=False)
    asset_type = Column(String(50), nullable=False)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())

    authorization_requests = db.relationship(
        'AuthorizationRequest',
        backref='asset',
        cascade='all, delete-orphan',
    )
    scan_runs = db.relationship('ScanRun', backref='asset', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Asset {self.name}>'

    def to_json(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'name': self.name,
            'target': self.target,
            'asset_type': self.asset_type
        }

class AuthorizationRequest(db.Model):
    __tablename__ = 'authorization_requests'

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, db.ForeignKey('assets.id'), nullable=False)
    document_path = Column(String(255), nullable=True)
    authorized_target = Column(String(120), nullable=True)
    status = Column(String(20), nullable=False, default='pending')
    expires_at = Column(db.DateTime, nullable=False)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())

    def __repr__(self):
        return f'<AuthorizationRequest {self.id}>'

    def to_json(self):
        return {
            'id': self.id,
            'asset_id': self.asset_id,
            'document_path': self.document_path,
            'authorized_target': self.authorized_target,
            'status': self.status,
            'expires_at': self.expires_at
        }


class ScanRun(db.Model):
    __tablename__ = 'scan_runs'

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, db.ForeignKey('assets.id'), nullable=False)
    user_id = Column(Integer, db.ForeignKey('users.id'), nullable=False)
    status = Column(String(20), nullable=False, default='pending')
    results_json = Column(db.JSON)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())
    completed_at = Column(db.DateTime)

    def __repr__(self):
        return f'<ScanRun {self.id}>'

    def to_json(self):
        return {
            'id': self.id,
            'asset_id': self.asset_id,
            'user_id': self.user_id,
            'status': self.status,
            'results_json': self.results_json,
            'created_at': self.created_at,
            'completed_at': self.completed_at
        }


class ScanSchedule(db.Model):
    __tablename__ = 'scan_schedules'

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, db.ForeignKey('assets.id'), nullable=False)
    user_id = Column(Integer, db.ForeignKey('users.id'), nullable=False)
    name = Column(String(120), nullable=False)
    scan_type = Column(String(50), nullable=False)
    profile = Column(String(50), nullable=True)
    config_json = Column(db.JSON, nullable=False, default=dict)
    interval_minutes = Column(Integer, nullable=False)
    enabled = Column(db.Boolean, nullable=False, default=True)
    next_run_at = Column(db.DateTime, nullable=False)
    last_run_at = Column(db.DateTime, nullable=True)
    last_status = Column(String(20), nullable=True)
    last_scan_run_id = Column(Integer, db.ForeignKey('scan_runs.id'), nullable=True)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())
    updated_at = Column(db.DateTime, default=db.func.current_timestamp(), onupdate=db.func.current_timestamp())

    asset = db.relationship('Asset', backref='scan_schedules')
    user = db.relationship('User', backref='scan_schedules')
    last_scan_run = db.relationship('ScanRun', foreign_keys=[last_scan_run_id])

    def to_json(self):
        return {
            'id': self.id,
            'asset_id': self.asset_id,
            'user_id': self.user_id,
            'name': self.name,
            'scan_type': self.scan_type,
            'profile': self.profile,
            'config': self.config_json or {},
            'interval_minutes': self.interval_minutes,
            'enabled': self.enabled,
            'next_run_at': self.next_run_at,
            'last_run_at': self.last_run_at,
            'last_status': self.last_status,
            'last_scan_run_id': self.last_scan_run_id,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
        }


class TelegramAccountLink(db.Model):
    __tablename__ = 'telegram_account_links'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, db.ForeignKey('users.id'), nullable=False, unique=True)
    telegram_user_id = Column(String(64), nullable=False, unique=True)
    chat_id = Column(String(64), nullable=False, unique=True)
    notifications_enabled = Column(db.Boolean, nullable=False, default=False)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())


class TelegramLinkChallenge(db.Model):
    __tablename__ = 'telegram_link_challenges'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True)
    expires_at = Column(db.DateTime, nullable=False)
    created_at = Column(db.DateTime, default=db.func.current_timestamp())


class RevokedToken(db.Model):
    __tablename__ = 'revoked_tokens'

    jti = Column(String(64), primary_key=True)
    expires_at = Column(db.DateTime, nullable=False, index=True)
