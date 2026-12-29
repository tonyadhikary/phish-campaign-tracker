import json
import os
import time

import httpx
import psycopg
import pytest

from tracker.casefile import CaseFile
from tracker.db import Store
from tracker.domains import parse_name
from tracker.fetch import Fetcher

HOST = os.environ.get("TEST_DB_HOST", "127.0.0.1:55432")
ADMIN_URL = f"postgresql://postgres:test@{HOST}/tracker"
COLLECTOR_URL = f"postgresql://tracker_collector:test@{HOST}/tracker"
INVESTIGATOR_URL = f"postgresql://tracker_investigator:test@{HOST}/tracker"
WEB_URL = f"postgresql://tracker_web:test@{HOST}/tracker"


def eventually(check, seconds=5):
    """The database frees a closed connection's claim a moment later, not at once."""
    end = time.monotonic() + seconds
    while not (result := check()) and time.monotonic() < end:
        time.sleep(0.05)
    return result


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


class FakeWeb:
    """Stands in for the outside services. Tests never go online."""

    def __init__(self):
        self.requests = []
        self.answers = {}

    def on(self, host, answer):
        """answer: a function of the request returning JSON data, a Response, or an exception"""
        self.answers[host] = answer
        return self

    def __call__(self, request):
        self.requests.append(request)
        reply = self.answers[request.url.host](request)
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, httpx.Response):
            return reply
        return json_reply(reply)

    def to(self, host):
        return [r for r in self.requests if r.url.host == host]

    def fetcher(self):
        return Fetcher(None, transport=httpx.MockTransport(self), sleep=lambda s: None)


def json_reply(data, status=200, headers=None):
    content = httpx.ByteStream(json.dumps(data).encode())
    return httpx.Response(status, headers=headers, stream=content)


@pytest.fixture
def web():
    return FakeWeb()


@pytest.fixture
def casefile(admin):
    c = CaseFile(INVESTIGATOR_URL)
    yield c
    c.close()
