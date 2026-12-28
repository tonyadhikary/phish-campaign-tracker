from datetime import UTC, datetime, timedelta

import pytest

from tracker.health import assess

NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)


def rows(state="running", caught_up=(), **shards):
    """shards: name -> (seconds since last save, seconds since last entry)"""
    return {
        "state": {"state": state, "message": "", "updated_at": NOW},
        "positions": [
            {
                "log_name": name,
                "family": name[:5],
                "next_index": 0,
                "tree_size": 0 if name in caught_up else 9999,
                "updated_at": NOW - timedelta(seconds=saved),
                "last_entry_at": None if entry is None else NOW - timedelta(seconds=entry),
            }
            for name, (saved, entry) in shards.items()
        ],
    }


def status(r):
    [family] = assess(r, NOW)
    return family.status


@pytest.mark.parametrize("seconds, expected", [(299, "ok"), (301, "quiet")])
def test_quiet_after_five_minutes(seconds, expected):
    assert status(rows(Gouda2027h1=(seconds, seconds))) == expected


def test_old_quiet_shard_does_not_warn():
    r = rows(caught_up=["Gouda2026h2"], Gouda2026h2=(90_000, 90_000), Gouda2027h1=(5, 20))
    assert status(r) == "ok"


def test_fresh_log_does_not_hide_one_that_is_behind():
    r = rows(caught_up=["Gouda2026h2"], Gouda2026h2=(5, 20), Gouda2027h1=(5, 3000))
    [family] = assess(r, NOW)
    assert (family.status, family.behind_seconds) == ("catching_up", 3000)


def test_fresh_log_does_not_hide_one_that_is_stuck():
    r = rows(Gouda2026h2=(400, 3000), Gouda2027h1=(5, 20))
    assert status(r) == "quiet"


def test_catching_up():
    r = rows("catching_up", Gouda2027h1=(5, 7200))
    [family] = assess(r, NOW)
    assert (family.status, family.behind_seconds) == ("catching_up", 7200)


def test_quiet_wins_over_catching_up():
    assert status(rows("catching_up", Gouda2027h1=(400, 7200))) == "quiet"


def test_deliberate_stop_is_not_quiet():
    assert status(rows("stopped", Gouda2027h1=(9999, 9999))) == "stopped"


def test_paused():
    assert status(rows("paused_storage", Gouda2027h1=(9999, 9999))) == "paused"


def test_position_without_entries():
    [family] = assess(rows(Gouda2027h1=(5, None)), NOW)
    assert (family.status, family.behind_seconds) == ("ok", None)
