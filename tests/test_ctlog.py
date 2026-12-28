import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tracker.ctlog import (
    CorruptTile,
    Shard,
    names_tile_url,
    parse_checkpoint,
    parse_names_tile,
    select_shards,
)

FIXTURES = Path(__file__).parent / "fixtures"
TILE_BODY = (FIXTURES / "names_tile.jsonl").read_bytes()
LOG_LIST = json.loads((FIXTURES / "log_list.json").read_text())
NOW = datetime(2026, 12, 28, tzinfo=UTC)
FAMILIES = ("Sycamore", "Gouda")


def test_selects_current_shards():
    assert {s.name for s in select_shards(LOG_LIST, FAMILIES, NOW)} == {
        "Let's Encrypt Sycamore2027h1",
        "IPng Networks Gouda2026h2",
        "IPng Networks Gouda2027h1",
    }


def test_expired_log_is_kept_until_drained():
    name = "IPng Networks Gouda2026h2"

    def selected(now, known=frozenset()):
        return name in {s.name for s in select_shards(LOG_LIST, FAMILIES, now, known)}

    assert not selected(datetime(2027, 1, 2, tzinfo=UTC))
    assert selected(datetime(2027, 1, 2, tzinfo=UTC), {name})
    assert not selected(datetime(2027, 1, 9, tzinfo=UTC), {name})


def test_known_log_is_kept_when_it_becomes_read_only():
    changed = copy.deepcopy(LOG_LIST)
    for operator in changed["operators"]:
        for log in operator["tiled_logs"]:
            log["state"] = {"readonly": {}}
    known = {"IPng Networks Gouda2027h1"}
    assert {s.name for s in select_shards(changed, FAMILIES, NOW, known)} == known


def test_selects_only_requested_family():
    assert {s.family for s in select_shards(LOG_LIST, ("Gouda",), NOW)} == {"Gouda"}


@pytest.mark.parametrize(
    "change",
    [
        {"monitoring_url": "http://mon.sycamore.ct.letsencrypt.org/2027h1/"},
        {"state": {"retired": {"timestamp": "2026-01-01T00:00:00Z"}}},
    ],
)
def test_ignores_unusable_shard(change):
    changed = copy.deepcopy(LOG_LIST)
    for operator in changed["operators"]:
        for log in operator["tiled_logs"]:
            log.update(change)
    assert select_shards(changed, FAMILIES, NOW) == []


@pytest.mark.parametrize("tile, path", [(5, "005"), (1234, "x001/234"), (1234067, "x001/x234/067")])
def test_tile_path(tile, path):
    shard = Shard("x", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")
    assert names_tile_url(shard, tile) == shard.base_url + "tile/names/" + path


def test_checkpoint():
    assert parse_checkpoint(b"origin\n2081077301\nhash\n\n- sig\n") == 2081077301


@pytest.mark.parametrize("body", [b"", b"origin", b"origin\n-5\nhash\n", b"<html>\nerror\n"])
def test_bad_checkpoint(body):
    with pytest.raises(ValueError):
        parse_checkpoint(body)


def test_parses_real_tile():
    entries = parse_names_tile(TILE_BODY, 10)
    assert len(entries) == 256
    assert (entries[0].index, entries[-1].index) == (2560, 2815)
    assert entries[0].logged_at.tzinfo is not None
    assert any(e.names for e in entries)


@pytest.mark.parametrize(
    "body",
    [
        b"not json\n" * 256,
        TILE_BODY[:500],
        b"",
        b"[]\n" * 256,
        b"\xff\n" * 256,
        (b"[" * 100_000 + b"\n") * 256,
    ],
)
def test_corrupt_tile(body):
    with pytest.raises(CorruptTile):
        parse_names_tile(body, 0)
