import os

import psycopg
import pytest

from tracker.db import Store
from tracker.domains import parse_name

HOST = os.environ.get("TEST_DB_HOST", "127.0.0.1:55432")
ADMIN_URL = f"postgresql://postgres:test@{HOST}/tracker"
COLLECTOR_URL = f"postgresql://tracker_collector:test@{HOST}/tracker"
INVESTIGATOR_URL = f"postgresql://tracker_investigator:test@{HOST}/tracker"
WEB_URL = f"postgresql://tracker_web:test@{HOST}/tracker"


def add_site(conn, domain="paytm-kyc.top", score=80, brand="Paytm", detected_at=None, logged=None):
    """Save a site directly and return its number."""
    name = parse_name(domain)
    return conn.execute(
        """INSERT INTO sites (domain, registered, brand, score, reasons, cert_names, logged_at,
           detected_at, source_log)
           VALUES (%s, %s, %s, %s, '["why"]', %s, coalesce(%s, now()), coalesce(%s, now()), 'log')
           RETURNING id""",
        (domain, name.registered, brand, score, [domain], logged, detected_at),
    ).fetchone()[0]


@pytest.fixture
def admin():
    with psycopg.connect(ADMIN_URL, autocommit=True, connect_timeout=5) as conn:
        conn.execute(
            "TRUNCATE sites, positions, gaps, daily_counts, evidence, alerts, blocklist_checks, "
            "blocklist_runs, openphish_hosts RESTART IDENTITY"
        )
        conn.execute("UPDATE collector_state SET state = 'stopped', message = ''")
        conn.execute(
            "UPDATE investigator_state SET mode = 'off', message = '', services = '{}', "
            "updated_at = NULL"
        )
        yield conn


@pytest.fixture
def store(admin):
    s = Store(COLLECTOR_URL)
    yield s
    s.close()
