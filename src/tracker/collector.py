"""Read new certificate names, score them, and save suspicious ones."""

import json
import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg

from tracker.config import Settings, load_brands, load_scoring, settings_from_env
from tracker.ctlog import (
    LOG_LIST_URL,
    TILE,
    CorruptTile,
    Entry,
    Shard,
    names_tile_url,
    parse_checkpoint,
    parse_names_tile,
    select_shards,
)
from tracker.db import BatchCounts, Hit, Store
from tracker.domains import parse_name
from tracker.fetch import BadBody, Fetcher, FetchFailed
from tracker.scorer import Scorer

log = logging.getLogger("collector")

TILES_PER_STEP = 16
CONNECTIONS_PER_FAMILY = 4
KEEP_SCORE = 20
MAX_BACKLOG = timedelta(hours=24)
BEHIND = timedelta(minutes=10)
CORRUPT_ATTEMPTS = 5
IDLE_SECONDS = 15
PAUSED_SECONDS = 60
STOP_WAIT = 20  # shorter than the time Docker allows before it ends the program
LOG_LIST_EVERY = timedelta(hours=6)
MAINTAIN_EVERY = timedelta(hours=1)

DatabaseLost = (psycopg.OperationalError, psycopg.InterfaceError)


def _read_tile(fetcher: Fetcher, shard: Shard, tile: int) -> list[Entry]:
    try:
        return parse_names_tile(fetcher.get(names_tile_url(shard, tile)), tile)
    except BadBody as error:
        raise CorruptTile(str(error)) from error


def _first_readable(fetcher: Fetcher, shard: Shard, start: int, end: int) -> datetime | None:
    for tile in range(start, end):
        try:
            return _read_tile(fetcher, shard, tile)[0].logged_at
        except CorruptTile:
            continue
    return None


def find_index_at(fetcher: Fetcher, shard: Shard, tree_size: int, when: datetime) -> int:
    """Return the start of the first full tile logged at or after the given time."""
    low, high = 0, tree_size // TILE
    while low < high:
        middle = (low + high) // 2
        logged_at = _first_readable(fetcher, shard, middle, high)
        if logged_at is not None and logged_at < when:
            low = middle + 1
        else:
            high = middle
    return low * TILE


class Collector:
    slice_seconds = 10.0  # how long one family works before the state is refreshed
    claim_seconds = 10.0

    def __init__(
        self,
        settings: Settings,
        store_factory: Callable[[], Store],
        fetcher: Fetcher,
        scorer: Scorer,
        clock: Callable[[], datetime],
    ):
        self._settings = settings
        self._store_factory = store_factory
        self._fetcher = fetcher
        self._scorer = scorer
        self._clock = clock
        self._store: Store | None = None
        self._shards: list[Shard] = []
        self._shards_checked: datetime | None = None
        self._maintained: datetime | None = None
        self._read_back: set[str] = set()
        self._jobs: dict[str, Future[bool]] = {}
        self._lost: Store | None = None
        self._paused = False
        self._sizes: dict[str, int] = {}
        self._idle_until: dict[str, float] = {}
        self._corrupt: dict[tuple[str, int], int] = {}
        self._tile_pools = {
            f: ThreadPoolExecutor(CONNECTIONS_PER_FAMILY) for f in settings.log_families
        }
        self._family_pool = ThreadPoolExecutor(max(1, len(settings.log_families)))

    # --- connection -------------------------------------------------------

    def connect(self) -> bool:
        """Open the database and claim the collector role."""
        store = self._store_factory()
        if not store.claim_collector():
            store.close()
            return False
        self._store = store
        return True

    def close(self) -> None:
        if self._store:
            self._store.close()
            self._store = None

    # --- reading ----------------------------------------------------------

    def step(self, shard: Shard) -> bool:
        """Read and save up to 16 tiles. Returns True when more are waiting."""
        store = self._store
        position = store.position(shard.name)
        size = self._tree_size(shard, position.next_index if position else None)
        full_tiles = size // TILE
        if position is None:
            start = max(full_tiles - 1, 0) * TILE
            if shard.name in self._read_back:
                oldest = self._clock() - MAX_BACKLOG
                start = min(start, find_index_at(self._fetcher, shard, size, oldest))
            store.save_batch(shard, start, size, None, (), BatchCounts(0, 0, 0, 0))
            next_index, last_entry_at = start, None
        else:
            next_index, last_entry_at = position.next_index, position.last_entry_at
            if size > position.tree_size:
                store.save_batch(shard, next_index, size, None, (), BatchCounts(0, 0, 0, 0))
        if next_index >= full_tiles * TILE:
            return False

        oldest = self._clock() - MAX_BACKLOG
        if last_entry_at and last_entry_at < oldest:
            newest = (full_tiles - 1) * TILE
            target = min(newest, find_index_at(self._fetcher, shard, size, oldest))
            if target > next_index:
                log.warning("%s: more than 24 hours behind, skipping ahead", shard.name)
                store.skip_to(shard, target, size, "too_old")
                next_index = target

        first = next_index // TILE
        tiles = range(first, min(first + TILES_PER_STEP, full_tiles))
        entries, problem = self._read_tiles(shard, tiles)
        if entries:
            hits, counts = self._score(entries)
            end = entries[-1].index + 1
            store.save_batch(shard, end, size, entries[-1].logged_at, hits, counts)
            return problem is None and end < full_tiles * TILE
        if isinstance(problem, CorruptTile):
            return self._handle_corrupt(store, shard, first, size, problem)
        raise problem

    def _tree_size(self, shard: Shard, next_index: int | None) -> int:
        """Ask the log for its size only when the known part is nearly used up."""
        known = self._sizes.get(shard.name, 0)
        if next_index is None or next_index + TILES_PER_STEP * TILE > known:
            known = parse_checkpoint(self._fetcher.get(shard.base_url + "checkpoint"))
            self._sizes[shard.name] = known
        return known

    def _read_tiles(self, shard: Shard, tiles: range) -> tuple[list[Entry], Exception | None]:
        """Download tiles together, keeping only the unbroken run from the start."""
        pool = self._tile_pools[shard.family]
        futures = [pool.submit(_read_tile, self._fetcher, shard, t) for t in tiles]
        wait(futures)
        entries: list[Entry] = []
        for future in futures:
            problem = future.exception()
            if problem:
                return entries, problem
            entries += future.result()
        return entries, None

    def _handle_corrupt(
        self, store: Store, shard: Shard, tile: int, size: int, problem: CorruptTile
    ) -> bool:
        key = (shard.name, tile)
        self._corrupt[key] = self._corrupt.get(key, 0) + 1
        log.warning("%s: tile %d is unusable (%s)", shard.name, tile, problem)
        if self._corrupt[key] < CORRUPT_ATTEMPTS:
            return False
        del self._corrupt[key]
        store.skip_to(shard, (tile + 1) * TILE, size, "corrupt_tile")
        return True

    def _score(self, entries: list[Entry]) -> tuple[list[Hit], BatchCounts]:
        best: dict[str, Hit] = {}
        names = rejected = 0
        for entry in entries:
            names += len(entry.names)
            parsed = [p for p in map(parse_name, entry.names) if p]
            rejected += len(entry.names) - len(parsed)
            for name in parsed:
                score = self._scorer.score(name)
                if score.value < KEEP_SCORE:
                    continue
                known = best.get(name.full)
                if known is None or score.value > known.score.value:
                    cert_names = tuple(dict.fromkeys(p.full for p in parsed))
                    best[name.full] = Hit(name, score, cert_names, entry.logged_at)
        return list(best.values()), BatchCounts(len(entries), names, rejected, len(best))

    # --- upkeep -----------------------------------------------------------

    def maintain(self) -> None:
        """Delete old low scores and pause when the database reaches its limit."""
        store = self._store
        store.prune(self._clock())
        size = store.size_bytes()
        if not self._paused and size >= self._settings.db_pause_bytes:
            store.prune(self._clock(), all_low=True)
            store.compact()
            size = store.size_bytes()
            self._paused = size >= self._settings.db_pause_bytes
        elif self._paused and size < self._settings.db_warn_bytes:
            self._paused = False

    def _refresh_shards(self) -> None:
        now = self._clock()
        if self._shards and now - self._shards_checked < LOG_LIST_EVERY:
            return
        try:
            log_list = json.loads(self._fetcher.get(LOG_LIST_URL))
            known = self._store.open_logs()
            shards = select_shards(log_list, self._settings.log_families, now, known)
        except (
            FetchFailed,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            RecursionError,
        ) as error:
            log.warning("could not refresh the log list: %s", error)
            shards = []
        if shards:
            selected = {s.name for s in shards}
            for name in known.keys() - selected:
                log.info("%s: no longer followed", name)
                self._store.close_log(name)
            # A new log in a family already being read may have started during a stop.
            families = set(known.values())
            self._read_back = {
                s.name for s in shards if s.family in families and s.name not in known
            }
            self._shards = shards
        self._shards_checked = now

    def _update_state(self) -> None:
        positions = [self._store.position(s.name) for s in self._shards]
        waiting = [
            p.last_entry_at
            for p in positions
            if p and p.last_entry_at and p.tree_size - p.next_index >= TILE
        ]
        behind = max((self._clock() - t for t in waiting), default=timedelta())
        self._store.set_state("catching_up" if behind > BEHIND else "running")

    # --- loop -------------------------------------------------------------

    def _work(self, family: str, stop: threading.Event) -> bool:
        """Work on one family for a short while. Returns True when more is waiting."""
        deadline = time.monotonic() + self.slice_seconds
        more = False
        for shard in [s for s in self._shards if s.family == family]:
            if time.monotonic() < self._idle_until.get(shard.name, 0):
                continue
            store = self._store
            if store is None:
                return False
            try:
                waiting = self.step(shard)
                while waiting and not stop.is_set() and time.monotonic() < deadline:
                    waiting = self.step(shard)
            except (FetchFailed, CorruptTile, ValueError) as error:
                log.warning("%s: %s", shard.name, error)
                waiting = False
            except DatabaseLost as error:
                log.warning("%s: %s", shard.name, error)
                self._lost = store
                return False
            if not waiting:
                self._idle_until[shard.name] = time.monotonic() + IDLE_SECONDS
            more = more or waiting
        return more

    def cycle(self, stop: threading.Event) -> float:
        """Do one round of work. Returns how many seconds to wait before the next."""
        try:
            if self._store is None and not self.connect():
                log.warning("waiting for the previous database connection to end")
                return 5
            now = self._clock()
            due = self._maintained is None or now - self._maintained >= MAINTAIN_EVERY
            if due or self._paused:
                self.maintain()
                self._maintained = now
            if self._paused:
                self._store.set_state("paused_storage", "The database reached its size limit")
                return PAUSED_SECONDS
            self._refresh_shards()
            families = self._settings.log_families
            for family in families:
                # A family that is still waiting on a slow log does not hold up the others.
                if family not in self._jobs:
                    self._jobs[family] = self._family_pool.submit(self._work, family, stop)
            wait(self._jobs.values(), timeout=self.slice_seconds + 1)
            finished = {f: job for f, job in self._jobs.items() if job.done()}
            for family in finished:
                del self._jobs[family]
            more = [job.result() for job in finished.values()]
            if self._lost is self._store:
                self.close()
                return 2
            self._update_state()
            return 0 if any(more) or self._jobs else IDLE_SECONDS
        except DatabaseLost as error:
            log.warning("database connection lost, reconnecting: %s", error)
            self.close()
            return 2

    def _claim(self, stop: threading.Event) -> bool:
        deadline = time.monotonic() + self.claim_seconds
        while True:
            try:
                if self.connect():
                    return True
                if time.monotonic() >= deadline:
                    return False
            except DatabaseLost as error:
                log.warning("waiting for the database: %s", error)
                deadline = time.monotonic() + self.claim_seconds
            if stop.wait(1):
                return True

    def run(self, stop: threading.Event) -> int:
        if not self._claim(stop):
            log.error("Another collector is already running")
            return 2
        log.info("collector started")
        while not stop.is_set():
            stop.wait(self.cycle(stop))
        wait(self._jobs.values(), timeout=STOP_WAIT)
        if self._store:
            try:
                self._store.set_state("stopped")
            except DatabaseLost as error:
                log.warning("could not record the stop: %s", error)
            self.close()
        log.info("collector stopped")
        return 0


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    config = Path(os.environ.get("CONFIG_DIR", "config"))
    settings = settings_from_env(os.environ)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    collector = Collector(
        settings,
        lambda: Store(settings.database_url),
        Fetcher(settings.proxy_url, sleep=stop.wait, stop=stop),
        Scorer(load_brands(config / "brands.yaml"), load_scoring(config / "scoring.yaml")),
        lambda: datetime.now(UTC),
    )
    return collector.run(stop)


if __name__ == "__main__":
    sys.exit(main())
