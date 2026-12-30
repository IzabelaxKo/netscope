import os
import warnings

from flask import Flask, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)

_raw_cors_origins = os.environ.get('CORS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173')
_cors_origins = [origin.strip() for origin in _raw_cors_origins.split(',') if origin.strip()]
CORS(app, origins=_cors_origins)

_secret_key = os.environ.get('SECRET_KEY')
if not _secret_key:
    _env = (os.environ.get('NETSCOPE_ENV') or os.environ.get('FLASK_ENV') or 'development').lower()
    if _env == 'production':
        raise RuntimeError('SECRET_KEY environment variable must be set in production.')
    warnings.warn(
        'SECRET_KEY is not set; using an insecure development fallback key.',
        RuntimeWarning,
        stacklevel=2,
    )
    _secret_key = 'netscope-dev-secret-key-change-in-production'

app.config['SECRET_KEY'] = _secret_key
app.config['TELEGRAM_BOT_TOKEN'] = os.environ.get('TELEGRAM_BOT_TOKEN')
app.config['TELEGRAM_BOT_USERNAME'] = os.environ.get('TELEGRAM_BOT_USERNAME', '').lstrip('@')
app.config['TELEGRAM_WEBHOOK_SECRET'] = os.environ.get('TELEGRAM_WEBHOOK_SECRET')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db'
db = SQLAlchemy(app)

app.json.sort_keys = False

@app.route('/')
def index():
    return jsonify({'message': 'Welcome to the API'}), 200
