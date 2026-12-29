from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import add_site, json_reply

from tracker.blocklists import Blocklists, read_openphish
from tracker.config import load_brands

BRANDS = load_brands(Path(__file__).parent.parent / "config" / "brands.yaml")
GOOGLE = "safebrowsing.googleapis.com"
FEED = "raw.githubusercontent.com"
KEY = "hush-4711"


class Clock:
    def __init__(self):
        self.now = datetime.now(UTC) + timedelta(seconds=5)

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def lists(web, clock):
    web.on(GOOGLE, lambda r: {"cacheDuration": "300s"})
    web.on(FEED, lambda r: httpx.Response(200, stream=httpx.ByteStream(b"")))
    return Blocklists(web.fetcher(), KEY, BRANDS, clock)


def run(lists, casefile, clock, times=5):
    for _ in range(times):
        lists.tick(casefile)
        clock.now += timedelta(seconds=11)


def checks(admin):
    return admin.execute(
        "SELECT first_checked_at, last_checked_at, first_listed_at FROM blocklist_checks"
    ).fetchall()


def test_asks_for_up_to_50_with_the_key_in_a_header(admin, casefile, lists, web, clock):
    for i in range(60):
        add_site(admin, f"site{i}.com")
    run(lists, casefile, clock)
    assert [len(r.url.params.get_list("urls")) for r in web.to(GOOGLE)] == [50, 10]
    for request in web.to(GOOGLE):
        assert request.headers["x-goog-api-key"] == KEY
        assert KEY not in str(request.url)


def test_only_likely_sites_are_checked(admin, casefile, lists, web, clock):
    add_site(admin, "low.com", 39)
    add_site(admin, "old.com", detected_at=clock.now - timedelta(days=31))
    add_site(admin, "nobody.ph")
    admin.execute("UPDATE sites SET standing = 'unregistered' WHERE domain = 'nobody.ph'")
    run(lists, casefile, clock)
    assert web.to(GOOGLE) == []


@pytest.mark.parametrize("cache, minutes", [("300s", 60), ("7200.5s", 121)])
def test_waits_at_least_an_hour_or_as_long_as_google_says(
    admin, casefile, lists, web, clock, cache, minutes
):
    add_site(admin)
    web.on(GOOGLE, lambda r: {"cacheDuration": cache})
    run(lists, casefile, clock)
    clock.now += timedelta(minutes=minutes - 2)
    run(lists, casefile, clock, 1)
    assert len(web.to(GOOGLE)) == 1
    clock.now += timedelta(minutes=2)
    run(lists, casefile, clock)
    assert len(web.to(GOOGLE)) == 2


def test_first_listing_time_is_kept_and_checking_ends(admin, casefile, lists, web, clock):
    add_site(admin, "login.sbi-kyc.com")
    run(lists, casefile, clock)
    assert checks(admin)[0][2] is None
    clock.now += timedelta(hours=2)
    listed_at = clock.now
    threat = {"url": "sbi-kyc.com/", "threatTypes": ["SOCIAL_ENGINEERING"]}
    web.on(GOOGLE, lambda r: {"threats": [threat], "cacheDuration": "300s"})
    run(lists, casefile, clock)
    clock.now += timedelta(hours=2)
    run(lists, casefile, clock)
    assert checks(admin)[0][2] == listed_at
    assert len(web.to(GOOGLE)) == 2


def test_similar_ending_is_not_a_match(admin, casefile, lists, web, clock):
    add_site(admin, "notsbi-kyc.com")
    web.on(GOOGLE, lambda r: {"threats": [{"url": "sbi-kyc.com/"}], "cacheDuration": "1s"})
    run(lists, casefile, clock)
    assert checks(admin)[0][2] is None


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(503),
        json_reply([]),
        json_reply({"threats": 5}),
        json_reply({}),
        json_reply({"cacheDuration": "1e400s"}),
        json_reply({"cacheDuration": "99999999999999s"}),
    ],
)
def test_failed_check_is_recorded_and_changes_no_site(admin, casefile, lists, web, clock, reply):
    add_site(admin)
    web.on(GOOGLE, lambda r: reply)
    run(lists, casefile, clock)
    assert checks(admin) == []
    assert admin.execute("SELECT ok FROM blocklist_runs WHERE source = 'google'").fetchall() == [
        (False,)
    ]


def test_refused_key_is_reported(admin, casefile, lists, web, clock):
    add_site(admin)
    web.on(GOOGLE, lambda r: json_reply({}, 403))
    run(lists, casefile, clock)
    assert "Safe Browsing" in lists.problem and KEY not in lists.problem


def test_key_is_tried_again_later(admin, casefile, lists, web, clock):
    add_site(admin)
    bad = {"error": {"details": [{"reason": "API_KEY_INVALID"}]}}
    web.on(GOOGLE, lambda r: json_reply(bad, 400))
    run(lists, casefile, clock)
    assert "Safe Browsing" in lists.problem
    assert len(web.to(GOOGLE)) == 1
    web.on(GOOGLE, lambda r: {"cacheDuration": "300s"})
    clock.now += timedelta(hours=6)
    run(lists, casefile, clock, 1)
    assert lists.problem == "" and len(checks(admin)) == 1


def test_one_name_google_cannot_read_does_not_stop_the_rest(admin, casefile, lists, web, clock):
    for i in range(20):
        add_site(admin, f"site{i}.com")

    def answer(request):
        if "site7.com" in request.url.params.get_list("urls"):
            return json_reply({"error": {"status": "INVALID_ARGUMENT"}}, 400)
        return {"cacheDuration": "300s"}

    web.on(GOOGLE, answer)
    run(lists, casefile, clock, 40)
    assert len(checks(admin)) == 19
    assert lists.problem == ""


def test_no_key_means_no_requests(admin, casefile, web, clock):
    add_site(admin)
    web.on(FEED, lambda r: httpx.Response(200, stream=httpx.ByteStream(b"")))
    run(Blocklists(web.fetcher(), None, BRANDS, clock), casefile, clock)
    assert web.to(GOOGLE) == []


def test_openphish_keeps_host_names_only():
    feed = b"""https://sbi-kyc.example/login?email=person@mail.test
http://files.example/paytm/verify.html
https://other.example/subsidy
http://[broken
not a link
https://192.0.2.1/x
"""
    assert read_openphish(b"https://www.a.example/", BRANDS) == {"a.example": False}
    assert read_openphish(feed, BRANDS) == {
        "sbi-kyc.example": True,
        "files.example": True,
        "other.example": False,
        "192.0.2.1": False,
    }


def test_openphish_is_read_every_six_hours_even_after_a_restart(admin, casefile, lists, web, clock):
    web.on(FEED, lambda r: httpx.Response(200, stream=httpx.ByteStream(b"https://a.example/x\n")))
    run(lists, casefile, clock)
    first = admin.execute("SELECT * FROM openphish_hosts").fetchall()
    run(Blocklists(web.fetcher(), KEY, BRANDS, clock), casefile, clock)
    assert len(web.to(FEED)) == 1
    clock.now += timedelta(hours=6)
    run(lists, casefile, clock)
    assert len(web.to(FEED)) == 2
    assert admin.execute("SELECT * FROM openphish_hosts").fetchall() == first
