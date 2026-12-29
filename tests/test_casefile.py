from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from conftest import INVESTIGATOR_URL, add_site, eventually

from tracker.casefile import CaseFile

NOW = datetime.now(UTC) + timedelta(minutes=1)


def drain(casefile, now=NOW):
    jobs = []
    while job := casefile.next_job(now):
        jobs.append((job.domain, job.kind))
        casefile.save(job, "done", {})
    return jobs


def test_best_and_newest_sites_first_and_page_evidence_last(admin, casefile):
    old = NOW - timedelta(hours=5)
    add_site(admin, "old.com", 50, detected_at=old)
    add_site(admin, "new.com", 50)
    add_site(admin, "top.com", 90, detected_at=old)
    add_site(admin, "low.com", 39)
    assert casefile.enqueue() == 9
    assert casefile.enqueue() == 0
    order = drain(casefile)
    assert [d for d, _ in order[::3]] == ["top.com", "new.com", "old.com"]
    assert [k for _, k in order[:3]] == ["dns", "registration", "urlscan"]
    assert "low.com" not in {d for d, _ in order}


def test_page_evidence_waits_for_the_other_lookups(admin, casefile):
    add_site(admin)
    casefile.enqueue()
    dns = casefile.next_job(NOW)
    casefile.retry(dns, NOW, "offline")
    casefile.save(casefile.next_job(NOW), "done", {})
    assert casefile.next_job(NOW) is None


def test_retries_then_tries_once_a_day(admin, casefile):
    add_site(admin)
    casefile.enqueue()
    now, waits = NOW, []
    for _ in range(5):
        job = casefile.next_job(now, skip={"registration", "urlscan"})
        casefile.retry(job, now, "offline")
        row = admin.execute(
            "SELECT status, next_try_at, data->>'reason' FROM evidence WHERE kind = 'dns'"
        ).fetchone()
        if row[1]:
            waits.append(row[1] - now)
            now = row[1]
    assert [w.total_seconds() / 60 for w in waits] == [5, 30, 120, 720, 1440]
    assert (row[0], row[2]) == ("failed", "offline")


def test_a_failed_recheck_keeps_the_earlier_result(admin, casefile):
    add_site(admin)
    casefile.enqueue()
    casefile.save(casefile.next_job(NOW), "done", {"a": 1}, next_try_at=NOW)
    for _ in range(5):
        admin.execute("UPDATE evidence SET next_try_at = %s WHERE kind = 'dns'", (NOW,))
        casefile.retry(casefile.next_job(NOW, skip={"registration"}), NOW, "offline")
    row = admin.execute(
        "SELECT status, next_try_at, data FROM evidence WHERE kind = 'dns'"
    ).fetchone()
    assert row == ("done", NOW + timedelta(days=1), {"a": 1})


def test_work_survives_a_restart(admin, casefile):
    add_site(admin)
    casefile.enqueue()
    casefile.save(casefile.next_job(NOW), "done", {})
    again = CaseFile(INVESTIGATOR_URL)
    assert again.next_job(NOW).kind == "registration"
    again.close()


def test_outside_text_is_cleaned_before_saving(admin, casefile):
    site = add_site(admin)
    casefile.enqueue()
    casefile.save(casefile.next_job(NOW), "done", {"title": "a\x00b\x1b" + "x" * 900, "n": [1]})
    data = casefile.evidence(site)["dns"]["data"]
    assert data["title"].startswith("abxx") and len(data["title"]) == 300
    assert data["n"] == [1]


def test_only_one_investigator(casefile):
    other = CaseFile(INVESTIGATOR_URL)
    assert eventually(casefile.claim_investigator)
    assert not other.claim_investigator()
    other.close()


def test_score_is_out_of_reach(casefile):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        casefile._one("UPDATE sites SET score = 1 RETURNING id")
