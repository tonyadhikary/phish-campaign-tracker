from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from conftest import COLLECTOR_URL, WEB_URL, eventually

from tracker.ctlog import Shard
from tracker.db import BatchCounts, Hit, Store
from tracker.domains import parse_name
from tracker.scorer import Score

SHARD = Shard("Gouda2027h1", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")
NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)


def hit(domain="paytm-kyc.top", score=80, cert_names=("paytm-kyc.top",)):
    return Hit(parse_name(domain), Score(score, "Paytm", ("why",)), cert_names, NOW)


def save(store, next_index=256, hits=(), counts=BatchCounts(256, 300, 1, 1)):  # noqa: B008
    store.save_batch(SHARD, next_index, 1024, NOW, hits, counts)


def test_batch_saves_hits_and_position_together(store):
    with pytest.raises(psycopg.errors.CheckViolation):
        save(store, hits=[hit(), hit("paytm-bad.top", score=101)])
    assert store.position(SHARD.name) is None
    assert store.sites(0, None, 50, 0) == []


def test_repeated_batch_does_not_duplicate(store):
    save(store, hits=[hit(score=60)])
    first = store.sites(0, None, 50, 0)[0]
    save(store, hits=[hit(score=80)])
    save(store, hits=[hit(score=50)])
    [again] = store.sites(0, None, 50, 0)
    assert again["score"] == 80
    assert again["detected_at"] == first["detected_at"]


def test_position_never_moves_back(store):
    save(store, next_index=100)
    save(store, next_index=50)
    assert store.position(SHARD.name).next_index == 100


def test_skip_records_gap(store, admin):
    save(store, next_index=256)
    store.skip_to(SHARD, 1024, 2048, "too_old")
    assert store.position(SHARD.name).next_index == 1024
    assert admin.execute("SELECT log_name, from_index, to_index, reason FROM gaps").fetchall() == [
        ("Gouda2027h1", 256, 1024, "too_old")
    ]


def test_closing_a_log_records_what_was_not_read(store, admin):
    save(store, next_index=256)  # the log holds 1024 entries
    store.close_log(SHARD.name)
    store.close_log(SHARD.name)
    assert admin.execute("SELECT from_index, to_index, reason FROM gaps").fetchall() == [
        (256, 1024, "log_closed")
    ]
    assert store.open_logs() == {}
    assert store.health_rows()["positions"] == []


def test_closing_a_finished_log_leaves_no_gap(store, admin):
    save(store, next_index=1024)
    store.close_log(SHARD.name)
    assert admin.execute("SELECT count(*) FROM gaps").fetchone() == (0,)


def test_second_collector_is_refused(store):
    other = Store(COLLECTOR_URL)
    assert eventually(store.claim_collector)
    assert other.claim_collector() is False
    store.close()
    assert eventually(other.claim_collector)
    other.close()


def test_prune(store, admin):
    save(store, hits=[hit("a-paytm.top", 39), hit("b-paytm.top", 40), hit("c-paytm.top", 39)])
    admin.execute("UPDATE sites SET detected_at = %s", (NOW - timedelta(days=8),))
    admin.execute(
        "UPDATE sites SET detected_at = %s WHERE domain = 'c-paytm.top'", (NOW - timedelta(days=6),)
    )
    assert store.prune(NOW) == 1
    assert {s["domain"] for s in store.sites(0, None, 50, 0)} == {"b-paytm.top", "c-paytm.top"}
    assert store.prune(NOW, all_low=True) == 1
    assert [s["domain"] for s in store.sites(0, None, 50, 0)] == ["b-paytm.top"]


def test_compact_and_size(store):
    save(store, hits=[hit()])
    store.compact()
    assert store.size_bytes() > 0


def test_certificate_names_are_limited(store):
    save(store, hits=[hit(cert_names=tuple(f"n{i}.top" for i in range(150)))])
    [row] = store.sites(0, None, 50, 0)
    assert len(store.site(row["id"])["cert_names"]) == 100


def test_filters(store):
    save(store, hits=[hit("a-paytm.top", 45), hit("b-paytm.top", 90)])
    assert [s["domain"] for s in store.sites(70, "Paytm", 50, 0)] == ["b-paytm.top"]
    assert store.sites(0, "SBI", 50, 0) == []
    assert store.site(999999) is None


def test_counts_add_up(store):
    save(store)
    save(store)
    [row] = store.health_rows()["counts"]
    assert (row["entries"], row["names"], row["rejected"], row["kept"]) == (512, 600, 2, 2)


def test_state(store):
    store.set_state("catching_up", "2 hours behind")
    state = store.health_rows()["state"]
    assert (state["state"], state["message"]) == ("catching_up", "2 hours behind")


def test_web_role_cannot_write(store):
    with (
        psycopg.connect(WEB_URL, autocommit=True) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute("UPDATE collector_state SET state = 'stopped'")
