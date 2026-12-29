import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import INVESTIGATOR_URL, add_site, json_reply

from tracker.casefile import CaseFile
from tracker.config import investigator_settings
from tracker.investigator import Investigator

CONFIG = Path(__file__).parent.parent / "config"
DNS = "cloudflare-dns.com"


class Clock:
    def __init__(self):
        self.now = datetime.now(UTC) + timedelta(minutes=1)

    def __call__(self):
        return self.now

    def monotonic(self):
        return self.now.timestamp()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def make(admin, web, clock):
    made = []

    def _make(mode="lookups", **env):
        env = {"DATABASE_URL": INVESTIGATOR_URL, "INVESTIGATE": mode} | env
        i = Investigator(
            investigator_settings(env),
            lambda: CaseFile(INVESTIGATOR_URL),
            web.fetcher(),
            CONFIG,
            clock,
            clock.monotonic,
        )
        assert i.connect()
        made.append(i)
        return i

    yield _make
    for i in made:
        i.close()


def row(admin, kind="dns"):
    return admin.execute(
        "SELECT status, next_try_at, data FROM evidence WHERE kind = %s", (kind,)
    ).fetchone()


def wildcard(request):
    if request.url.params["type"] == "A":
        return {"Status": 0, "Answer": [{"type": 1, "data": "10.0.0.1"}]}
    return {"Status": 0}


def test_off_does_nothing(admin, web, make):
    add_site(admin)
    make("off").tick()
    assert web.requests == []
    assert row(admin) is None


def test_unregistered_name_is_marked_and_cleared_when_registered(admin, web, make, clock):
    add_site(admin, "paytm-shop.ph")
    web.on(DNS, wildcard)
    investigator = make()
    investigator.tick()
    standing = "SELECT standing FROM sites"
    assert admin.execute(standing).fetchone() == ("unregistered",)
    status, again, _ = row(admin)
    assert again - clock.now == timedelta(days=1)

    clock.now = again
    web.on(
        DNS,
        lambda r: (
            {"Status": 0, "Answer": [{"type": 2, "data": "ns.example."}]}
            if r.url.params["type"] == "NS"
            else wildcard(r)
        ),
    )
    for _ in range(5):
        investigator.tick()
    assert admin.execute(standing).fetchone() == (None,)
    assert row(admin)[1] is None


def test_unregistered_name_is_checked_twice_more(admin, web, make, clock):
    add_site(admin, "paytm-shop.ph")
    web.on(DNS, wildcard)
    investigator = make()
    waits = []
    while True:
        for _ in range(4):
            investigator.tick()
        again = row(admin)[1]
        if again is None:
            break
        waits.append((again - clock.now).days)
        clock.now = again
    assert waits == [1, 7]


def test_name_without_address_is_checked_again(admin, web, make, clock):
    add_site(admin, "paytm-shop.ph")
    web.on(DNS, lambda r: {"Status": 3})
    make().tick()
    status, again, _ = row(admin)
    assert (status, again - clock.now) == ("none", timedelta(hours=6))


def test_rate_limit_pauses_that_kind_without_using_up_attempts(admin, web, make, clock):
    add_site(admin, "a.ph")
    add_site(admin, "b.ph")
    web.on(DNS, lambda r: httpx.Response(429, headers={"Retry-After": "120"}))
    investigator = make()
    for _ in range(4):
        investigator.tick()
    assert len(web.to(DNS)) == 1
    assert admin.execute("SELECT max(attempts) FROM evidence").fetchone() == (0,)
    clock.now += timedelta(seconds=121)
    investigator.tick()
    assert len(web.to(DNS)) == 2


@pytest.mark.parametrize("reply", [json_reply("odd"), httpx.ConnectError("offline")])
def test_bad_replies_are_retried_later(admin, web, make, clock, reply):
    add_site(admin, "a.ph")
    web.on(DNS, lambda r: reply)
    make().tick()
    status, again, data = row(admin)
    assert (status, again - clock.now) == ("pending", timedelta(minutes=5))


def test_reconnects_after_the_database_restarts(admin, web, make):
    add_site(admin, "a.ph")
    web.on(DNS, lambda r: {"Status": 3})
    investigator = make()
    admin.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        "WHERE usename = 'tracker_investigator'"
    )
    for _ in range(3):
        investigator.tick()
    assert row(admin)[0] == "none"


def test_run_stops_when_asked(make):
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    investigator = make("off")
    investigator.close()
    assert investigator.run(stop) == 0


def registered(date):
    return lambda r: {"events": [{"eventAction": "registration", "eventDate": date}]}


@pytest.mark.parametrize(
    "date, points",
    [("2026-12-20T00:00:00Z", 15), ("2026-12-30T00:00:00Z", 15), ("2026-11-01T00:00:00Z", 0)],
)
def test_new_domains_gain_points_once(admin, web, make, date, points):
    logged = datetime(2026, 12, 28, 12, tzinfo=UTC)
    add_site(admin, "sbi.paytm-shop.com", 55, logged=logged)
    web.on(DNS, lambda r: {"Status": 3}).on("rdap.verisign.com", registered(date))
    investigator = make()
    for _ in range(2):
        for _ in range(3):
            investigator.tick()
        admin.execute(
            "UPDATE evidence SET next_try_at = now(), status = 'pending' "
            "WHERE kind = 'registration'"
        )
    assert admin.execute("SELECT total FROM sites").fetchone() == (55 + points,)
    [reasons] = admin.execute("SELECT extra_reasons FROM sites").fetchone()
    if date.startswith("2026-12-20"):
        assert reasons == ["Registered 8 days before its certificate"]


def test_one_busy_registry_does_not_hold_up_the_others(admin, web, make):
    add_site(admin, "paytm-a.com", 90)
    add_site(admin, "paytm-b.dev", 80)
    web.on(DNS, lambda r: {"Status": 3})
    web.on("rdap.verisign.com", lambda r: httpx.Response(429, headers={"Retry-After": "86400"}))
    web.on("pubapi.registry.google", registered("2020-01-01T00:00:00Z"))
    investigator = make()
    for _ in range(6):
        investigator.tick()
    assert len(web.to("pubapi.registry.google")) == 1


def test_unknown_mode_is_refused():
    with pytest.raises(ValueError, match="INVESTIGATE"):
        investigator_settings({"DATABASE_URL": "x", "INVESTIGATE": "yes"})
