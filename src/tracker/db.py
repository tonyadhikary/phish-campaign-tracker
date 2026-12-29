"""Storage for sites, reading positions, gaps and counts."""

import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from tracker.ctlog import Shard
from tracker.domains import DomainName
from tracker.scorer import Score

COLLECTOR_LOCK = 7_401_001
LOW_SCORE = 40
KEEP_LOW_FOR = timedelta(days=7)
MAX_CERT_NAMES = 100


@dataclass(frozen=True)
class Hit:
    name: DomainName
    score: Score
    cert_names: tuple[str, ...]
    logged_at: datetime


@dataclass(frozen=True)
class BatchCounts:
    entries: int
    names: int
    rejected: int
    kept: int


@dataclass(frozen=True)
class Position:
    next_index: int
    tree_size: int
    last_entry_at: datetime | None


class Store:
    """One database connection. The lock keeps transactions from different threads apart."""

    def __init__(self, url: str):
        self._url = url
        self._lock = threading.RLock()
        self._conn = self._connect()

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(
            self._url,
            autocommit=True,
            row_factory=dict_row,
            connect_timeout=5,
            keepalives_idle=30,
            keepalives_interval=10,
            keepalives_count=3,
        )

    def close(self) -> None:
        self._conn.close()

    def reconnect(self) -> None:
        with self._lock:
            self._conn.close()
            self._conn = self._connect()

    def _all(self, query: str, params: Sequence = ()) -> list[dict]:
        with self._lock:
            return self._conn.execute(query, params).fetchall()

    def _one(self, query: str, params: Sequence = ()) -> dict | None:
        with self._lock:
            return self._conn.execute(query, params).fetchone()

    def claim_collector(self) -> bool:
        """Only one collector may run. The claim ends with the connection."""
        return self._one("SELECT pg_try_advisory_lock(%s) AS ok", (COLLECTOR_LOCK,))["ok"]

    def position(self, log_name: str) -> Position | None:
        row = self._one(
            "SELECT next_index, tree_size, last_entry_at FROM positions WHERE log_name = %s",
            (log_name,),
        )
        return Position(**row) if row else None

    def save_batch(
        self,
        shard: Shard,
        next_index: int,
        tree_size: int,
        last_entry_at: datetime | None,
        hits: Sequence[Hit],
        counts: BatchCounts,
    ) -> None:
        """Save results and the new position together, so a crash can only repeat work."""
        with self._lock, self._conn.transaction():
            for hit in hits:
                self._save_hit(shard, hit)
            self._conn.execute(
                """
                INSERT INTO daily_counts AS c (day, log_name, entries, names, rejected, kept)
                VALUES ((now() AT TIME ZONE 'UTC')::date, %s, %s, %s, %s, %s)
                ON CONFLICT (day, log_name) DO UPDATE SET
                    entries = c.entries + excluded.entries,
                    names = c.names + excluded.names,
                    rejected = c.rejected + excluded.rejected,
                    kept = c.kept + excluded.kept
                """,
                (shard.name, counts.entries, counts.names, counts.rejected, counts.kept),
            )
            self._advance(shard, next_index, tree_size, last_entry_at)

    def _save_hit(self, shard: Shard, hit: Hit) -> None:
        self._conn.execute(
            """
            INSERT INTO sites AS s
                (domain, registered, brand, score, reasons, cert_names, logged_at, source_log)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (domain) DO UPDATE SET
                score = excluded.score, brand = excluded.brand, reasons = excluded.reasons
            WHERE excluded.score > s.score
            """,
            (
                hit.name.full,
                hit.name.registered,
                hit.score.brand,
                hit.score.value,
                Jsonb(list(hit.score.reasons)),
                list(hit.cert_names[:MAX_CERT_NAMES]),
                hit.logged_at,
                shard.name,
            ),
        )

    def _advance(
        self, shard: Shard, next_index: int, tree_size: int, last_entry_at: datetime | None
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO positions AS p
                (log_name, family, next_index, tree_size, last_entry_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (log_name) DO UPDATE SET
                next_index = greatest(p.next_index, excluded.next_index),
                tree_size = greatest(p.tree_size, excluded.tree_size),
                last_entry_at = greatest(p.last_entry_at, excluded.last_entry_at),
                closed = false,
                updated_at = now()
            """,
            (shard.name, shard.family, next_index, tree_size, last_entry_at),
        )

    def skip_to(self, shard: Shard, next_index: int, tree_size: int, reason: str) -> None:
        """Move forward without reading, and record what was missed."""
        with self._lock, self._conn.transaction():
            self._conn.execute(
                """
                INSERT INTO gaps (log_name, from_index, to_index, reason)
                SELECT log_name, next_index, %s, %s FROM positions WHERE log_name = %s
                """,
                (next_index, reason, shard.name),
            )
            self._advance(shard, next_index, tree_size, None)

    def open_logs(self) -> dict[str, str]:
        """Logs being read, as name -> family."""
        rows = self._all("SELECT log_name, family FROM positions WHERE NOT closed")
        return {r["log_name"]: r["family"] for r in rows}

    def close_log(self, log_name: str) -> None:
        """Stop following a log, and record anything in it that was not read."""
        with self._lock, self._conn.transaction():
            self._conn.execute(
                """
                INSERT INTO gaps (log_name, from_index, to_index, reason)
                SELECT log_name, next_index, tree_size, 'log_closed' FROM positions
                WHERE log_name = %s AND NOT closed AND next_index < tree_size
                """,
                (log_name,),
            )
            self._conn.execute(
                """
                UPDATE positions SET closed = true, next_index = greatest(next_index, tree_size)
                WHERE log_name = %s
                """,
                (log_name,),
            )

    def set_state(self, state: str, message: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE collector_state SET state = %s, message = %s, updated_at = now()",
                (state, message),
            )

    def size_bytes(self) -> int:
        return self._one("SELECT pg_database_size(current_database()) AS size")["size"]

    def prune(self, now: datetime, all_low: bool = False) -> int:
        """Delete low-scoring sites after a week, or all of them when space is needed."""
        cutoff = now if all_low else now - KEEP_LOW_FOR
        with self._lock:
            return self._conn.execute(
                "DELETE FROM sites WHERE score < %s AND (%s OR detected_at < %s)",
                (LOW_SCORE, all_low, cutoff),
            ).rowcount

    def compact(self) -> None:
        """Give space back. A plain delete does not reduce the size on disk."""
        with self._lock:
            self._conn.execute("VACUUM FULL sites")

    def sites(
        self,
        min_score: int,
        brand: str | None,
        limit: int,
        offset: int,
        unregistered: bool = False,
    ) -> list[dict]:
        return self._all(
            """
            SELECT id, domain, brand, total AS score, reasons, standing, detected_at FROM sites
            WHERE total >= %s AND (%s::text IS NULL OR brand = %s) AND (%s OR standing IS NULL)
            ORDER BY detected_at DESC, id DESC LIMIT %s OFFSET %s
            """,
            (min_score, brand, brand, unregistered, limit, offset),
        )

    def site(self, site_id: int) -> dict | None:
        return self._one("SELECT * FROM sites WHERE id = %s", (site_id,))

    def evidence(self, site_id: int) -> dict[str, dict]:
        rows = self._all(
            "SELECT kind, status, checked_at, data FROM evidence WHERE site_id = %s", (site_id,)
        )
        return {r["kind"]: r for r in rows}

    def blocklist(self, site_id: int) -> dict | None:
        return self._one(
            """
            SELECT last_checked_at, first_listed_at FROM blocklist_checks
            WHERE site_id = %s AND source = 'google'
            """,
            (site_id,),
        )

    def investigation(self) -> dict:
        """The investigator's state and how much work is in each condition."""
        counts = self._one(
            """
            SELECT count(*) FILTER (WHERE status IN ('pending', 'waiting')) AS waiting,
                   count(*) FILTER (WHERE status = 'failed') AS failed,
                   count(*) FILTER (WHERE status IN ('done', 'none', 'unavailable')) AS finished
            FROM evidence
            """
        )
        return self._one("SELECT * FROM investigator_state") | counts

    def health_rows(self) -> dict:
        return {
            "state": self._one("SELECT state, message, updated_at FROM collector_state"),
            "positions": self._all("SELECT * FROM positions WHERE NOT closed ORDER BY log_name"),
            "gaps": self._all("SELECT * FROM gaps ORDER BY id DESC LIMIT 10"),
            "counts": self._all(
                """
                SELECT * FROM daily_counts
                WHERE day = (now() AT TIME ZONE 'UTC')::date ORDER BY log_name
                """
            ),
            "size_bytes": self.size_bytes(),
        }
