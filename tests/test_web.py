from datetime import UTC, datetime

import pytest
from conftest import WEB_URL
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from tracker.ctlog import Shard
from tracker.db import BatchCounts, Hit, Store
from tracker.domains import parse_name
from tracker.scorer import Score
from tracker.web import create_app

SHARD = Shard("Gouda2027h1", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")
BAD = "<script>alert(1)</script>"


@pytest.fixture
def client(store):
    web = Store(WEB_URL)
    app = create_app(web, lambda: datetime.now(UTC))
    yield TestClient(app, base_url="http://127.0.0.1:8080")
    web.close()


@pytest.fixture
def add(store):
    def _add(domain="paytm-kyc.top", score=80, brand="Paytm", reason="why"):
        now = datetime.now(UTC)
        hit = Hit(parse_name(domain), Score(score, brand, (reason,)), (domain,), now)
        store.save_batch(SHARD, 256, 256, now, [hit], BatchCounts(256, 256, 0, 1))

    return _add


def test_empty_state(client):
    assert "No suspicious sites yet" in client.get("/").text


def test_site_page_is_safe(client, add):
    add(reason=BAD)
    for page in ("/", "/sites/1"):
        html = client.get(page).text
        assert "<script" not in html
        assert "hxxps://paytm-kyc[.]top" in html
        assert "paytm-kyc.top" not in html


def test_site_page_shows_reason(client, add):
    add(reason="Looks like paytm")
    assert "Looks like paytm" in client.get("/sites/1").text


def test_low_scores_are_hidden_by_default(client, add):
    add("low-paytm.top", 39)
    add("mid-paytm.top", 40)
    html = client.get("/").text
    assert "mid-paytm" in html
    assert "low-paytm" not in html
    assert "low-paytm" in client.get("/?min_score=0").text


def test_unregistered_names_are_hidden_by_default(client, add, admin):
    add()
    admin.execute("UPDATE sites SET standing = 'unregistered'")
    assert "paytm-kyc" not in client.get("/").text
    assert "Probably not registered" in client.get("/?unregistered=true").text
    assert "Probably not registered" in client.get("/sites/1").text


def test_extra_points_count_towards_the_score(client, add, admin):
    add(score=60)
    admin.execute("UPDATE sites SET extra_points = 15, extra_reasons = '[\"Very new\"]'")
    assert ">75<" in client.get("/?min_score=70").text
    html = client.get("/sites/1").text
    assert ">75<" in html and "Very new" in html


def test_brand_filter(client, add):
    add("paytm-kyc.top")
    add("sbi-kyc.top", brand="SBI")
    html = client.get("/", params={"brand": "SBI"}).text
    assert "sbi-kyc" in html
    assert "paytm-kyc" not in html


def test_empty_brand_means_all(client, add):
    add()
    assert "paytm-kyc" in client.get("/?brand=&min_score=40").text


def test_pages(client, add):
    for i in range(51):
        add(f"paytm-{i:02d}.top")
    assert "?page=2" in client.get("/").text.replace("&amp;", "&").replace("&page", "?page")
    assert client.get("/?page=2").text.count("hxxps://") == 1


@pytest.mark.parametrize("path", ["/", "/health", "/sites/999999", "/healthz", "/?min_score=x"])
def test_security_headers(client, path):
    headers = client.get(path).headers
    assert headers["Content-Security-Policy"] == (
        "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"


@pytest.mark.parametrize("query", ["min_score=abc", "min_score=999", "min_score=-1", "page=0"])
def test_filters_reject_bad_input(client, query):
    assert client.get("/?" + query).status_code == 422


@pytest.mark.parametrize("path", ["/sites/999999", "/sites/99999999999999999999", "/docs"])
def test_unknown_page(client, path):
    assert client.get(path).status_code in (404, 422)


def test_other_host_names_are_refused(client):
    # Stops a website from reaching this page through a name that points at the laptop.
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def save_evidence(admin, kind, status, data):
    admin.execute(
        "INSERT INTO evidence (site_id, kind, status, checked_at, data) "
        "VALUES (1, %s, %s, now(), %s)",
        (kind, status, Jsonb(data)),
    )


def test_evidence_page(client, add, admin):
    add()
    network = {"asn": 64500, "owner": "EXAMPLE, US", "prefix": "192.0.2.0/24", "country": "US"}
    save_evidence(
        admin,
        "dns",
        "done",
        {"addresses": ["192.0.2.1"], "networks": [network], "nameservers": ["ns1.evil.test"]},
    )
    save_evidence(
        admin,
        "registration",
        "done",
        {"registered_at": "2026-12-20T10:00:00+00:00", "registrar": "Reg Ltd"},
    )
    scan = "01a2c247-0c69-724b-abdc-9d3e49b8c9d8"
    save_evidence(
        admin, "urlscan", "done", {"scan_id": scan, "title": BAD, "final_domain": "evil.test"}
    )
    html = client.get("/sites/1").text
    for text in ("192.0.2.1", "EXAMPLE, US", "Reg Ltd", "20 Dec 2026", "evil[.]test"):
        assert text in html
    assert f'href="https://urlscan.io/result/{scan}/"' in html
    assert "<script" not in html and "&lt;script&gt;" in html
    assert "evil.test" not in html


def test_scan_link_needs_a_genuine_number(client, add, admin):
    add()
    save_evidence(admin, "urlscan", "done", {"scan_id": '"><a href="https://evil.test'})
    assert 'href="https://' not in client.get("/sites/1").text


def test_blocklist_times(client, add, admin):
    add()
    assert "Unavailable. No Google Safe Browsing key is set" in client.get("/sites/1").text
    admin.execute("""UPDATE investigator_state SET services = '{"safe_browsing": true}'""")
    assert "Not checked against Google Safe Browsing yet" in client.get("/sites/1").text
    admin.execute("INSERT INTO blocklist_checks VALUES (1, 'google', now(), now(), now(), NULL)")
    html = client.get("/sites/1").text
    assert "Not listed when last checked" in html
    admin.execute("UPDATE blocklist_checks SET first_listed_at = '2026-12-29T10:00:00Z'")
    html = client.get("/sites/1").text
    assert "first seen listed on 29 Dec 2026, 15:30 IST" in html
    assert "Advisory provided by Google" in html


def test_missing_evidence_says_why(client, add, admin):
    add()
    assert "Not checked yet" in client.get("/sites/1").text
    save_evidence(admin, "registration", "unavailable", {"reason": "No public lookup"})
    save_evidence(admin, "dns", "failed", {"reason": "No answer"})
    html = client.get("/sites/1").text
    assert "Unavailable. No public lookup" in html
    assert "Could not be checked. No answer" in html


def test_health_shows_the_investigator(client, add, admin):
    add()
    assert "Not running" in client.get("/health").text
    admin.execute("UPDATE investigator_state SET updated_at = now()")
    assert "Investigating is switched off" in client.get("/health").text
    save_evidence(admin, "dns", "failed", {})
    admin.execute(
        "UPDATE investigator_state SET mode = 'lookups', updated_at = now(), "
        'services = \'{"urlscan": true, "discord": false}\''
    )
    html = client.get("/health").text
    assert "Running" in html and "1 failed" in html
    admin.execute("UPDATE investigator_state SET updated_at = now() - interval '5 minutes'")
    assert "Not running" in client.get("/health").text


def test_health_page(client, add):
    add()
    html = client.get("/health").text
    assert "Gouda" in html
    assert "of 500 MB" in html


def test_recovers_after_database_restart(client, admin):
    client.get("/")
    admin.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'tracker_web'"
    )
    assert client.get("/").status_code == 503
    assert client.get("/").status_code == 200
