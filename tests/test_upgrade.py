import subprocess
from pathlib import Path

import psycopg
import pytest
from conftest import ADMIN_URL, COLLECTOR_URL, INVESTIGATOR_URL, add_site

ROOT = Path(__file__).parent.parent
NAME = "upgrade_test"


def upgrade():
    subprocess.run(
        ["docker", "compose", "-f", str(ROOT / "compose.test.yaml"), "exec", "-T"]
        + ["-e", f"POSTGRES_DB={NAME}", "db", "sh"]
        + ["/docker-entrypoint-initdb.d/03-investigation.sh"],
        check=True,
        capture_output=True,
        env=None,
    )


@pytest.fixture
def old_database(admin):
    """A database as phase 1 left it."""
    admin.execute(f"DROP DATABASE IF EXISTS {NAME}")
    admin.execute(f"CREATE DATABASE {NAME}")
    with psycopg.connect(ADMIN_URL.replace("/tracker", f"/{NAME}"), autocommit=True) as conn:
        conn.execute((ROOT / "db" / "01-schema.sql").read_text())
        yield conn
    admin.execute(f"DROP DATABASE {NAME}")


def test_upgrade_keeps_existing_sites_and_is_repeatable(old_database):
    old_database.execute(
        """INSERT INTO sites (domain, registered, brand, score, reasons, cert_names, logged_at,
           source_log) VALUES ('a.example', 'a.example', 'SBI', 65, '["why"]', '{a.example}',
           now(), 'log')"""
    )
    upgrade()
    query = "SELECT domain, score, total, extra_points, standing FROM sites"
    assert old_database.execute(query).fetchall() == [("a.example", 65, 65, 0, None)]
    old_database.execute("UPDATE sites SET extra_points = 15")
    upgrade()
    assert old_database.execute(query).fetchall() == [("a.example", 65, 80, 15, None)]


def test_total_stops_at_100(admin):
    site = add_site(admin, score=95)
    admin.execute("UPDATE sites SET extra_points = 15 WHERE id = %s", (site,))
    assert admin.execute("SELECT total FROM sites").fetchone() == (100,)


def test_investigator_cannot_change_score_or_delete(admin):
    add_site(admin)
    with psycopg.connect(INVESTIGATOR_URL, autocommit=True) as conn:
        conn.execute("UPDATE sites SET extra_points = 5")
        for query in ("UPDATE sites SET score = 1", "DELETE FROM sites", "DELETE FROM gaps"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(query)


def test_collector_can_delete_sites_that_have_evidence(admin):
    site = add_site(admin)
    admin.execute("INSERT INTO evidence (site_id, kind) VALUES (%s, 'dns')", (site,))
    with psycopg.connect(COLLECTOR_URL, autocommit=True) as conn:
        conn.execute("DELETE FROM sites")
    assert admin.execute("SELECT count(*) FROM evidence").fetchone() == (0,)
