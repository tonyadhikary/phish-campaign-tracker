import os

import psycopg
import pytest

from tracker.db import Store

HOST = os.environ.get("TEST_DB_HOST", "127.0.0.1:55432")
ADMIN_URL = f"postgresql://postgres:test@{HOST}/tracker"
COLLECTOR_URL = f"postgresql://tracker_collector:test@{HOST}/tracker"
WEB_URL = f"postgresql://tracker_web:test@{HOST}/tracker"


@pytest.fixture
def admin():
    with psycopg.connect(ADMIN_URL, autocommit=True, connect_timeout=5) as conn:
        conn.execute("TRUNCATE sites, positions, gaps, daily_counts RESTART IDENTITY")
        conn.execute("UPDATE collector_state SET state = 'stopped', message = ''")
        yield conn


@pytest.fixture
def store(admin):
    s = Store(COLLECTOR_URL)
    yield s
    s.close()
