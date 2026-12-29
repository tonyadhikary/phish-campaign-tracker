import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from conftest import add_site, json_reply

from tracker.alerts import Alerter, site_message
from tracker.ctlog import Shard
from tracker.db import BatchCounts

HOOK = "https://discord.com/api/webhooks/1/hush-4711"
SHARD = Shard("Gouda2027h1", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")


class Clock:
    def __init__(self):
        self.now = datetime.now(UTC)

    def __call__(self):
        return self.now

    def monotonic(self):
        return self.now.timestamp()

    def forward(self, **time):
        self.now += timedelta(**time)


@pytest.fixture
def clock():
    return Clock()


class Channel:
    def __init__(self, web):
        self.web = web
        self.reply = None
        web.on("discord.com", lambda r: self.reply or json_reply({"id": "1"}))

    @property
    def messages(self):
        return [json.loads(r.read())["content"] for r in self.web.to("discord.com")]


@pytest.fixture
def channel(web):
    return Channel(web)


@pytest.fixture
def alerter(web, clock, channel):
    return Alerter(web.fetcher(), HOOK, clock, clock.monotonic)


@pytest.fixture
def started(alerter, casefile, clock, channel):
    """An alerter that has already sent its first summary."""
    alerter.tick(casefile)
    assert len(channel.messages) == 1
    clock.forward(minutes=1)
    return alerter


def settle(admin, site):
    for kind in ("dns", "registration", "urlscan"):
        admin.execute(
            "INSERT INTO evidence (site_id, kind, status) VALUES (%s, %s, 'done')", (site, kind)
        )


def add_ready(admin, clock, domain="paytm-kyc.top", score=80):
    site = add_site(admin, domain, score, detected_at=clock.now)
    settle(admin, site)
    return site


SITE = {
    "id": 7,
    "domain": "sbi-kyc.example.com",
    "brand": "SBI",
    "total": 85,
    "reasons": ["The brand is not part of the registered name (example.com)"],
    "extra_reasons": ["Registered 2 days before its certificate"],
}


def test_message_cannot_ping_or_link():
    evidence = {
        "dns": {"status": "done", "data": {"networks": [{"owner": "@everyone **Bad** <x>, US"}]}},
        "registration": {"status": "done", "data": {"registrar": "Reg.com `Ltd`"}},
    }
    body = site_message(SITE, evidence)
    text = body["content"]
    assert body["allowed_mentions"] == {"parse": []}
    assert "hxxps://sbi-kyc[.]example[.]com" in text
    assert "example.com" not in text
    assert "suspected" in text.lower()
    assert "Registered 2 days before" in text
    assert "@" not in text and "<" not in text and "Bad" in text
    assert "http://127.0.0.1:8080/sites/7" in text


def test_message_fits_the_limit():
    long = SITE | {"reasons": ["x" * 3000], "domain": "a" * 250 + ".com"}
    assert len(site_message(long, {})["content"]) <= 2000


def test_no_webhook_means_no_requests(admin, casefile, web, clock):
    add_ready(admin, clock)
    Alerter(web.fetcher(), None, clock, clock.monotonic).tick(casefile)
    assert web.requests == []


def test_first_run_sends_one_summary_instead_of_a_flood(admin, casefile, alerter, channel, clock):
    for i in range(12):
        settle(admin, add_site(admin, f"old{i}.com", detected_at=clock.now - timedelta(days=2)))
    add_ready(admin, clock, "new.com")
    for _ in range(10):
        alerter.tick(casefile)
        clock.forward(minutes=1)
    assert len(channel.messages) == 2
    assert "12 earlier" in channel.messages[0]
    assert "new[.]com" in channel.messages[1]


def test_one_alert_per_site_even_after_a_restart(admin, casefile, started, channel, web, clock):
    add_ready(admin, clock)
    started.tick(casefile)
    clock.forward(minutes=5)
    Alerter(web.fetcher(), HOOK, clock, clock.monotonic).tick(casefile)
    assert len(channel.messages) == 2


def test_waits_for_evidence_but_not_for_ever(admin, casefile, started, channel, clock):
    site = add_site(admin, detected_at=clock.now)
    admin.execute(
        "INSERT INTO evidence (site_id, kind, status) VALUES (%s, 'dns', 'done')", (site,)
    )
    started.tick(casefile)
    clock.forward(minutes=29)
    started.tick(casefile)
    assert len(channel.messages) == 1
    clock.forward(minutes=2)
    started.tick(casefile)
    assert len(channel.messages) == 2


def test_low_and_unregistered_sites_are_not_sent(admin, casefile, started, channel, clock):
    add_ready(admin, clock, "low.com", 69)
    add_ready(admin, clock, "nobody.ph")
    admin.execute("UPDATE sites SET standing = 'unregistered' WHERE domain = 'nobody.ph'")
    started.tick(casefile)
    assert len(channel.messages) == 1


def test_speed_limits(admin, casefile, started, channel, clock):
    for i in range(15):
        add_ready(admin, clock, f"site{i}.com")
    started.tick(casefile)
    started.tick(casefile)
    assert len(channel.messages) == 2  # at least 30 seconds apart
    for _ in range(50):
        clock.forward(seconds=31)
        started.tick(casefile)
    assert len(channel.messages) == 11  # the summary and 10 alerts in the first hour
    clock.forward(hours=1)
    started.tick(casefile)
    assert len(channel.messages) == 12


def test_failed_alert_is_sent_later(admin, casefile, started, channel, clock):
    add_ready(admin, clock)
    channel.reply = httpx.Response(500)
    started.tick(casefile)
    started.tick(casefile)
    assert len(channel.messages) == 2
    channel.reply = None
    clock.forward(minutes=6)
    started.tick(casefile)
    clock.forward(minutes=6)
    started.tick(casefile)
    assert len(channel.messages) == 3


def test_waits_as_long_as_discord_asks(admin, casefile, started, channel, clock):
    add_ready(admin, clock)
    channel.reply = httpx.Response(429, headers={"Retry-After": "90"})
    started.tick(casefile)
    channel.reply = None
    clock.forward(seconds=80)
    started.tick(casefile)
    assert len(channel.messages) == 2
    clock.forward(seconds=11)
    started.tick(casefile)
    assert len(channel.messages) == 3


def test_deleted_webhook_stops_sending(admin, casefile, started, channel, clock):
    add_ready(admin, clock)
    channel.reply = json_reply({}, 404)
    for _ in range(3):
        started.tick(casefile)
        clock.forward(minutes=10)
    assert len(channel.messages) == 2
    assert "webhook" in started.problem and "hush" not in started.problem


# --- sources ---------------------------------------------------------------


def collector(store, admin, saved_at, state="running"):
    store.save_batch(SHARD, 0, 9999, saved_at, (), BatchCounts(0, 0, 0, 0))
    admin.execute("UPDATE positions SET updated_at = %s", (saved_at,))
    store.set_state(state)


def watch(alerter, casefile, clock, minutes):
    for _ in range(minutes * 2):
        alerter.tick(casefile)
        clock.forward(seconds=30)


def test_quiet_and_recovered_once_each(admin, store, casefile, started, channel, clock):
    collector(store, admin, clock.now - timedelta(minutes=6))
    started.tick(casefile)
    assert len(channel.messages) == 1  # one bad check is not enough
    watch(started, casefile, clock, 20)
    assert len(channel.messages) == 2
    assert "Gouda" in channel.messages[1] and "quiet" in channel.messages[1]
    for _ in range(12):
        collector(store, admin, clock.now)
        watch(started, casefile, clock, 1)
    assert len(channel.messages) == 3
    assert "again" in channel.messages[2]


def test_normal_stop_is_not_reported(admin, store, casefile, started, channel, clock):
    collector(store, admin, clock.now - timedelta(minutes=6), state="stopped")
    watch(started, casefile, clock, 20)
    assert len(channel.messages) == 1


def test_waking_from_sleep_is_not_reported(admin, store, casefile, started, channel, clock):
    collector(store, admin, clock.now)
    watch(started, casefile, clock, 4)
    clock.forward(hours=8)
    started.tick(casefile)  # the collector has not saved anything yet
    clock.forward(minutes=1)
    collector(store, admin, clock.now)
    for _ in range(12):
        collector(store, admin, clock.now)
        watch(started, casefile, clock, 1)
    assert len(channel.messages) == 1


def test_restart_does_not_rush_older_sites(admin, casefile, started, channel, web, clock):
    site = add_site(admin, detected_at=clock.now - timedelta(hours=3))
    admin.execute(
        "INSERT INTO evidence (site_id, kind, status) VALUES (%s, 'dns', 'done')", (site,)
    )
    later = Alerter(web.fetcher(), HOOK, clock, clock.monotonic)
    later.tick(casefile)
    assert len(channel.messages) == 1
    clock.forward(minutes=31)
    later.tick(casefile)
    assert len(channel.messages) == 2
