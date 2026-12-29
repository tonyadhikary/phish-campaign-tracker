"""The investigator's storage: work still to do, evidence, alerts and blocklist times."""

import math
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta

from psycopg.types.json import Jsonb

from tracker.db import Store

INVESTIGATOR_LOCK = 7_401_002
INVESTIGATE_AT = 40
KINDS = ("dns", "registration", "urlscan")
RETRY_AFTER = (
    timedelta(minutes=5),
    timedelta(minutes=30),
    timedelta(hours=2),
    timedelta(hours=12),
)
THEN_EVERY = timedelta(days=1)
MAX_TRIES = 30
MAX_TEXT = 300
ALERT_AT = 70
_UNSENT = f"""
    FROM sites s WHERE s.total >= {ALERT_AT} AND s.standing IS NULL
    AND NOT EXISTS (SELECT FROM alerts a WHERE a.kind = 'site' AND a.site_id = s.id)
"""


@dataclass(frozen=True)
class Job:
    site_id: int
    domain: str
    total: int
    standing: str | None
    logged_at: datetime
    kind: str
    status: str
    attempts: int
    data: dict


def clean(value):
    """Outside text loses control characters and anything past a sensible length."""
    if isinstance(value, str):
        return "".join(c for c in value if c.isprintable())[:MAX_TEXT]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value]
    return value


class CaseFile(Store):
    def claim_investigator(self) -> bool:
        return self._one("SELECT pg_try_advisory_lock(%s) AS ok", (INVESTIGATOR_LOCK,))["ok"]

    def _run(self, query: str, params=()) -> int:
        with self._lock:
            return self._conn.execute(query, params).rowcount

    # --- work -------------------------------------------------------------

    def enqueue(self) -> int:
        """Add work for sites that have none yet."""
        return self._run(
            """
            INSERT INTO evidence (site_id, kind)
            SELECT s.id, k FROM sites s CROSS JOIN unnest(%s::text[]) AS k
            WHERE s.score >= %s
              AND NOT EXISTS (SELECT FROM evidence e WHERE e.site_id = s.id AND e.kind = k)
            ON CONFLICT DO NOTHING
            """,
            (list(KINDS), INVESTIGATE_AT),
        )

    def next_job(self, now: datetime, skip: Collection[str] = ()) -> Job | None:
        """The most suspicious site first. Page evidence waits for the other lookups."""
        row = self._one(
            """
            SELECT e.site_id, s.domain, s.total, s.standing, s.logged_at,
                   e.kind, e.status, e.attempts, e.data
            FROM evidence e JOIN sites s ON s.id = e.site_id
            WHERE e.next_try_at <= %s AND NOT e.kind = ANY(%s)
              AND (e.kind <> 'urlscan' OR NOT EXISTS (
                  SELECT FROM evidence o WHERE o.site_id = e.site_id AND (
                      o.kind = 'dns' AND o.status IN ('pending', 'failed')
                      OR o.kind = 'registration' AND o.status = 'pending')))
            ORDER BY s.total DESC, s.detected_at DESC, s.id, e.kind LIMIT 1
            """,
            (now, list(skip)),
        )
        return Job(**row) if row else None

    def save(self, job: Job, status: str, data: dict, next_try_at: datetime | None = None) -> None:
        self._run(
            """
            UPDATE evidence SET status = %s, data = %s, next_try_at = %s, attempts = 0,
                checked_at = now()
            WHERE site_id = %s AND kind = %s
            """,
            (status, Jsonb(clean(data)), next_try_at, job.site_id, job.kind),
        )

    def retry(self, job: Job, now: datetime, reason: str) -> None:
        """Try again later, in the end once a day. An earlier result is kept."""
        tries = job.attempts + 1
        soon = job.attempts < len(RETRY_AFTER)
        wait = RETRY_AFTER[job.attempts] if soon else THEN_EVERY
        again = now + wait if tries < MAX_TRIES else None
        status, data = job.status, job.data
        if job.status in ("pending", "waiting"):
            data = data | {"reason": reason}
            status = job.status if soon else "failed"
        self._run(
            """
            UPDATE evidence SET status = %s, data = %s, attempts = %s, next_try_at = %s
            WHERE site_id = %s AND kind = %s
            """,
            (status, Jsonb(clean(data)), tries, again, job.site_id, job.kind),
        )

    def reopen_scan(self, site_id: int) -> None:
        """The name did not lead anywhere before, and now it does."""
        self._run(
            """
            UPDATE evidence SET status = 'pending', next_try_at = now(), attempts = 0, data = '{}'
            WHERE site_id = %s AND kind = 'urlscan' AND status NOT IN ('done', 'waiting')
            """,
            (site_id,),
        )

    def reopen_unsent_scans(self) -> None:
        """Sending has been switched on since these sites were looked at."""
        self._run(
            """
            UPDATE evidence e
            SET status = 'pending', next_try_at = now(), attempts = 0, data = '{}'
            FROM sites s WHERE s.id = e.site_id AND s.detected_at > now() - interval '30 days'
              AND e.kind = 'urlscan' AND e.data ? 'unsent'
            """
        )

    # --- conclusions about a site -------------------------------------------

    def set_extra(self, site_id: int, points: int, reasons: list[str]) -> None:
        self._run(
            "UPDATE sites SET extra_points = %s, extra_reasons = %s WHERE id = %s",
            (points, Jsonb(clean(reasons)), site_id),
        )

    def set_standing(self, site_id: int, standing: str | None) -> None:
        self._run("UPDATE sites SET standing = %s WHERE id = %s", (standing, site_id))

    def report(self, mode: str, message: str, services: dict[str, bool]) -> None:
        self._run(
            """
            UPDATE investigator_state
            SET mode = %s, message = %s, services = %s, updated_at = now()
            """,
            (mode, clean(message), Jsonb(services)),
        )

    # --- alerts -------------------------------------------------------------

    def alerts_started(self) -> bool:
        return self._one("SELECT EXISTS (SELECT FROM alerts WHERE kind = 'summary') AS yes")["yes"]

    def count_unsent(self, before: datetime) -> int:
        return self._one(f"SELECT count(*) AS n {_UNSENT} AND s.detected_at < %s", (before,))["n"]

    def start_alerts(self, now: datetime, before: datetime) -> None:
        """Mark older sites as skipped, so the first connection does not cause a flood."""
        with self._lock, self._conn.transaction():
            self._conn.execute(
                f"""
                INSERT INTO alerts (kind, site_id, sent_at, skipped)
                SELECT 'site', s.id, %s, true {_UNSENT} AND s.detected_at < %s
                """,
                (now, before),
            )
            self._conn.execute("INSERT INTO alerts (kind, sent_at) VALUES ('summary', %s)", (now,))

    def alerts_since(self, when: datetime) -> int:
        return self._one(
            "SELECT count(*) AS n FROM alerts WHERE kind = 'site' AND NOT skipped AND sent_at > %s",
            (when,),
        )["n"]

    def next_alert(self, waited_since: datetime) -> dict | None:
        """The oldest unsent site whose evidence is ready, or that has waited long enough."""
        return self._one(
            f"""
            SELECT s.* {_UNSENT}
            AND EXISTS (SELECT FROM evidence d WHERE d.site_id = s.id AND d.kind = 'dns'
                AND d.status IN ('done', 'none'))
            AND (
                s.detected_at < %s
                OR (SELECT count(*) FROM evidence e WHERE e.site_id = s.id
                    AND e.status NOT IN ('pending', 'waiting')) = %s)
            ORDER BY s.detected_at, s.id LIMIT 1
            """,  # noqa: S608 (only fixed text is joined)
            (waited_since, len(KINDS)),
        )

    def record_alert(
        self, kind: str, now: datetime, site_id: int | None = None, subject: str = ""
    ) -> None:
        self._run(
            """
            INSERT INTO alerts (kind, site_id, subject, sent_at) VALUES (%s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (kind, site_id, subject, now),
        )

    def last_source_alert(self, family: str) -> str | None:
        row = self._one(
            """
            SELECT kind FROM alerts WHERE kind IN ('quiet', 'recovered') AND subject = %s
            ORDER BY id DESC LIMIT 1
            """,
            (family,),
        )
        return row["kind"] if row else None

    # --- blocklists -----------------------------------------------------------

    def due_for_blocklist(
        self,
        source: str,
        now: datetime,
        detected_after: datetime,
        limit: int,
        skip: Collection[int] = (),
    ) -> dict[str, int]:
        """Sites to check, as domain -> site number. A listed site is not checked again."""
        rows = self._all(
            """
            SELECT s.id, s.domain FROM sites s
            LEFT JOIN blocklist_checks c ON c.site_id = s.id AND c.source = %s
            WHERE s.total >= %s AND s.standing IS NULL AND s.detected_at > %s
              AND NOT s.id = ANY(%s::bigint[])
              AND c.first_listed_at IS NULL AND (c.site_id IS NULL OR c.next_check_at <= %s)
            ORDER BY c.next_check_at NULLS FIRST, s.id LIMIT %s
            """,
            (source, INVESTIGATE_AT, detected_after, list(skip), now, limit),
        )
        return {r["domain"]: r["id"] for r in rows}

    def save_blocklist(
        self, source: str, now: datetime, next_check_at: datetime, listed: dict[int, bool]
    ) -> None:
        with self._lock, self._conn.transaction():
            for site_id, is_listed in listed.items():
                self._conn.execute(
                    """
                    INSERT INTO blocklist_checks AS c (site_id, source, first_checked_at,
                        last_checked_at, next_check_at, first_listed_at)
                    SELECT id, %s, %s, %s, %s, %s FROM sites WHERE id = %s
                    ON CONFLICT (site_id, source) DO UPDATE SET
                        last_checked_at = excluded.last_checked_at,
                        next_check_at = excluded.next_check_at,
                        first_listed_at = coalesce(c.first_listed_at, excluded.first_listed_at)
                    """,
                    (source, now, now, next_check_at, now if is_listed else None, site_id),
                )
            self.record_blocklist_run(source, now, ok=True)

    def save_openphish(self, hosts: dict[str, bool], now: datetime) -> None:
        with self._lock, self._conn.transaction():
            for host, mentions in hosts.items():
                self._conn.execute(
                    """
                    INSERT INTO openphish_hosts AS h VALUES (%s, %s, %s)
                    ON CONFLICT (host) DO UPDATE SET
                        mentions_brand = h.mentions_brand OR excluded.mentions_brand
                    """,
                    (clean(host), now, mentions),
                )
            self.record_blocklist_run("openphish", now, ok=True)

    def record_blocklist_run(self, source: str, now: datetime, ok: bool) -> None:
        self._run(
            "INSERT INTO blocklist_runs (source, ran_at, ok) VALUES (%s, %s, %s)", (source, now, ok)
        )

    def last_blocklist_run(self, source: str) -> datetime | None:
        """The last successful run."""
        return self._one(
            "SELECT max(ran_at) AS last FROM blocklist_runs WHERE source = %s AND ok", (source,)
        )["last"]
