import os
import sys

from sqlalchemy import inspect, text

# Ensure backend/api is in sys.path
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from config import app, db
from endpoints.admin_endpoints import *
from endpoints.assets_endpoints import *
from endpoints.diagnostics_endpoints import *
from endpoints.user_endpoints import *
from endpoints.users_endpoints import *

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        authorization_columns = {
            column['name']
            for column in inspect(db.engine).get_columns('authorization_requests')
        }
        if 'authorized_target' not in authorization_columns:
            with db.engine.begin() as connection:
                connection.execute(
                    text(
                        'ALTER TABLE authorization_requests '
                        'ADD COLUMN authorized_target VARCHAR(120)'
                    )
                )
    debug_enabled = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
    app.run(debug=debug_enabled)
