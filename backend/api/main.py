import os
import sys
import threading
import time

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
from endpoints.schedule_endpoints import process_due_scan_schedules
from endpoints.telegram_endpoints import *


def _initialize_database() -> None:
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


def _start_schedule_worker() -> None:
    def _worker() -> None:
        while True:
            time.sleep(60)
            try:
                process_due_scan_schedules()
            except Exception as exc:
                app.logger.error(
                    'Unexpected scheduled scan processor failure: error_type=%s',
                    type(exc).__name__,
                )

    thread = threading.Thread(
        target=_worker,
        name='netscope-schedule-worker',
        daemon=True,
    )
    thread.start()

if __name__ == '__main__':
    if '--init-db' in sys.argv:
        _initialize_database()
        raise SystemExit(0)
    if app.config['NETSCOPE_ENV'] == 'production':
        raise RuntimeError('Do not run the Flask development server in production.')
    _initialize_database()
    _start_schedule_worker()
    debug_enabled = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
    app.run(host='127.0.0.1', debug=debug_enabled)
