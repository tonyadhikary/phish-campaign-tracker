import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import COLLECTOR_URL

from tracker.collector import Collector, find_index_at
from tracker.config import load_brands, load_scoring, settings_from_env
from tracker.ctlog import LOG_LIST_URL, TILE, Shard
from tracker.db import Store
from tracker.fetch import Fetcher
from tracker.scorer import Scorer

CONFIG = Path(__file__).parent.parent / "config"
NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)
SHARD = Shard("IPng Networks Gouda2027h1", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")
LOG_LIST = {
    "operators": [
        {
            "tiled_logs": [
                {
                    "description": SHARD.name,
                    "monitoring_url": SHARD.base_url,
                    "state": {"usable": {}},
                    "temporal_interval": {
                        "start_inclusive": "2027-01-01T00:00:00Z",
                        "end_exclusive": "2027-07-01T00:00:00Z",
                    },
                }
            ]
        }
    ]
}


class FakeLog:
    """A certificate log with a fixed number of tiles, each covering an equal time span."""

    def __init__(self, tiles, seconds_per_tile=1):
        self.size = tiles * TILE
        self.tiles = tiles
        self.seconds = seconds_per_tile
        self.names = {}
        self.broken = set()
        self.offline = False
        self.read = []

    def logged_at(self, tile):
        return NOW - timedelta(seconds=(self.tiles - tile) * self.seconds)

    def __call__(self, request):
        if self.offline:
            return httpx.Response(503)
        url = str(request.url)
        if url == LOG_LIST_URL:
            return self.reply(json.dumps(LOG_LIST))
        if url.endswith("/checkpoint"):
            return self.reply(f"origin\n{self.size}\nhash\n")
        tile = int(url.split("/tile/names/")[1].replace("x", "").replace("/", ""))
        self.read.append(tile)
        if tile in self.broken:
            return self.reply("broken")
        stamp = int(self.logged_at(tile).timestamp() * 1000)
        rows = [
            {"Timestamp": stamp, "DNS": self.names.get(tile * TILE + i, ["example.com"])}
            for i in range(TILE)
        ]
        return self.reply("\n".join(json.dumps(r) for r in rows) + "\n")

    @staticmethod
    def reply(text):
        return httpx.Response(200, stream=httpx.ByteStream(text.encode()))


def make(log, factory=lambda: Store(COLLECTOR_URL)):
    fetcher = Fetcher(None, transport=httpx.MockTransport(log), sleep=lambda s: None)
    scorer = Scorer(load_brands(CONFIG / "brands.yaml"), load_scoring(CONFIG / "scoring.yaml"))
    settings = settings_from_env({"DATABASE_URL": COLLECTOR_URL, "LOG_FAMILIES": "Gouda"})
    return Collector(settings, factory, fetcher, scorer, lambda: NOW)


@pytest.fixture
def collector(admin):
    made = []

    def build(log, factory=lambda: Store(COLLECTOR_URL)):
        made.append(make(log, factory))
        assert made[-1].connect()
        return made[-1]

    yield build
    for c in made:
        c.close()


def place(admin, tile, age):
    admin.execute(
        "INSERT INTO positions (log_name, family, next_index, tree_size, last_entry_at)"
        " VALUES (%s, 'Gouda', %s, %s, %s)",
        (SHARD.name, tile * TILE, tile * TILE, NOW - age),
    )


def position(admin):
    return admin.execute("SELECT next_index FROM positions").fetchone()[0]


def gaps(admin):
    return admin.execute("SELECT from_index, to_index, reason FROM gaps").fetchall()


def domains(admin):
    return [r[0] for r in admin.execute("SELECT domain FROM sites ORDER BY domain")]


def test_new_log_starts_at_newest_tile(admin, collector):
    log = FakeLog(100)
    collector(log).step(SHARD)
    assert log.read == [99]
    assert position(admin) == 100 * TILE


def test_collects_and_resumes(admin, collector):
    log = FakeLog(3)
    log.names[300] = ["*.paytm-kyc-update.top", "www.paytm-kyc-update.top"]
    place(admin, 0, timedelta(minutes=1))
    first = collector(log)
    assert first.step(SHARD) is False
    assert domains(admin) == ["paytm-kyc-update.top"]
    assert position(admin) == 768
    first.close()
    log.read.clear()
    collector(log).step(SHARD)
    assert log.read == []


def test_reports_more_work(admin, collector):
    place(admin, 0, timedelta(minutes=1))
    assert collector(FakeLog(40)).step(SHARD) is True
    assert position(admin) == 16 * TILE


def test_crash_before_save_repeats_batch(admin, collector):
    log = FakeLog(3)
    log.names[0] = ["paytm-kyc-update.top"]
    place(admin, 0, timedelta(minutes=1))

    class Crashing(Store):
        crashed = False

        def save_batch(self, *args):
            if not Crashing.crashed:
                Crashing.crashed = True
                raise RuntimeError("crash")
            super().save_batch(*args)

    c = collector(log, lambda: Crashing(COLLECTOR_URL))
    with pytest.raises(RuntimeError):
        c.step(SHARD)
    assert position(admin) == 0
    c.step(SHARD)
    assert domains(admin) == ["paytm-kyc-update.top"]
    assert gaps(admin) == []


def test_long_stop_skips_and_records_gap(admin, collector):
    log = FakeLog(300, seconds_per_tile=600)  # 50 hours of data
    place(admin, 120, timedelta(hours=30))
    collector(log).step(SHARD)
    # 24 hours is 144 tiles, so tile 156 is the first one inside the limit.
    assert gaps(admin) == [(120 * TILE, 156 * TILE, "too_old")]
    assert position(admin) == (156 + 16) * TILE


def test_short_stop_has_no_gap(admin, collector):
    log = FakeLog(300, seconds_per_tile=600)
    place(admin, 252, timedelta(hours=8))
    c = collector(log)
    while c.step(SHARD):
        pass
    assert gaps(admin) == []
    assert position(admin) == 300 * TILE
    assert sorted(log.read) == list(range(252, 300))


def test_find_index_at_reads_few_tiles():
    log = FakeLog(100_000, seconds_per_tile=1)
    fetcher = Fetcher(None, transport=httpx.MockTransport(log), sleep=lambda s: None)
    index = find_index_at(fetcher, SHARD, log.size, NOW - timedelta(seconds=500))
    assert index == 99_500 * TILE
    assert len(log.read) < 20


def test_corrupt_tile_is_skipped_after_five_attempts(admin, collector):
    log = FakeLog(4)
    log.broken = {1}
    place(admin, 0, timedelta(minutes=1))
    c = collector(log)
    c.step(SHARD)  # saves tile 0, then stops at the broken one
    for _ in range(4):
        c.step(SHARD)
    assert gaps(admin) == []
    c.step(SHARD)
    assert gaps(admin) == [(256, 512, "corrupt_tile")]
    c.step(SHARD)
    assert position(admin) == 1024


def test_network_failure_never_skips(admin, collector):
    log = FakeLog(4)
    place(admin, 1, timedelta(minutes=1))
    c = collector(log)
    c.cycle(threading.Event())
    log.offline = True
    log.size += 10 * TILE
    before = position(admin)
    for _ in range(7):
        c.cycle(threading.Event())
    assert position(admin) == before
    assert gaps(admin) == []


def test_reconnects_after_lost_database_connection(admin, collector):
    log = FakeLog(3)
    place(admin, 0, timedelta(minutes=1))
    c = collector(log)
    admin.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'tracker_collector'"
    )
    c.cycle(threading.Event())
    c.cycle(threading.Event())
    assert position(admin) == 768
    assert gaps(admin) == []


def test_smaller_checkpoint_is_ignored(admin, collector):
    log = FakeLog(4)
    place(admin, 4, timedelta(minutes=1))
    log.size = 512
    assert collector(log).step(SHARD) is False
    assert position(admin) == 1024


def test_junk_names_are_counted(admin, collector):
    log = FakeLog(1)
    log.names[5] = ["paytm\x00.com", "sbi-kyc-verify.com"]
    collector(log).step(SHARD)
    row = admin.execute("SELECT entries, names, rejected, kept FROM daily_counts").fetchone()
    assert row == (256, 257, 1, 1)
    saved = admin.execute("SELECT cert_names FROM sites").fetchone()[0]
    assert saved == ["sbi-kyc-verify.com"]


def test_pauses_at_size_limit(admin, collector, monkeypatch):
    log = FakeLog(4)
    place(admin, 0, timedelta(minutes=1))
    monkeypatch.setattr(Store, "size_bytes", lambda self: 500_000_000)
    c = collector(log)
    c.cycle(threading.Event())
    assert log.read == []
    assert admin.execute("SELECT state FROM collector_state").fetchone()[0] == "paused_storage"
    monkeypatch.setattr(Store, "size_bytes", lambda self: 399_000_000)
    c.cycle(threading.Event())
    assert position(admin) == 1024


def test_state_shows_catching_up(admin, collector):
    log = FakeLog(400, seconds_per_tile=60)
    place(admin, 0, timedelta(hours=6))
    c = collector(log)
    c.slice_seconds = 0
    c.cycle(threading.Event())
    assert admin.execute("SELECT state FROM collector_state").fetchone()[0] == "catching_up"


def test_stop_is_recorded(admin):
    stop = threading.Event()
    stop.set()
    assert make(FakeLog(2)).run(stop) == 0
    assert admin.execute("SELECT state FROM collector_state").fetchone()[0] == "stopped"


def test_second_collector_exits(admin, collector, caplog):
    collector(FakeLog(1))
    other = make(FakeLog(1))
    other.claim_seconds = 0
    assert other.run(threading.Event()) == 2
    assert "Another collector is already running" in caplog.text
