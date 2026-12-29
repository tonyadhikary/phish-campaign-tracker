"""Collect public evidence about suspected sites. Only approved services are ever contacted."""

import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tracker import registration, urlscan
from tracker.alerts import Alerter
from tracker.blocklists import Blocklists
from tracker.casefile import ALERT_AT, KINDS, CaseFile, Job
from tracker.collector import DatabaseLost
from tracker.config import InvestigatorSettings, investigator_settings, load_brands, load_scoring
from tracker.dns import Resolver
from tracker.domains import parse_name
from tracker.fetch import Fetcher, FetchFailed, KeyRefused, RateLimited
from tracker.registration import load_registries

log = logging.getLogger("investigator")

OFF_SECONDS = 30
IDLE_SECONDS = 5
BUSY_SECONDS = 0.5
REPORT_EVERY = 30
NEW_DOMAIN = timedelta(days=30)
FIRST_COLLECT = timedelta(seconds=15)
NEXT_COLLECT = timedelta(seconds=30)
KEY_AGAIN = timedelta(hours=1)
GIVE_UP_COLLECTING = timedelta(minutes=10)
CHECK_AGAIN = {
    "unregistered": (timedelta(days=1), timedelta(days=7)),
    "none": (timedelta(hours=6), timedelta(hours=24)),
}


class Investigator:
    claim_seconds = 10.0

    def __init__(
        self,
        settings: InvestigatorSettings,
        casefile_factory: Callable[[], CaseFile],
        fetcher: Fetcher,
        config: Path,
        clock: Callable[[], datetime],
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self._settings = settings
        self._casefile_factory = casefile_factory
        self._fetcher = fetcher
        self._clock = clock
        self._monotonic = monotonic
        self._case: CaseFile | None = None
        self._paused: dict[str, datetime] = {}
        self._key_problem = ""
        self._reported: float | None = None
        self._resolver = Resolver(fetcher, monotonic)
        self._registries = load_registries(config / "registries.yaml")
        self._new_domain_points = load_scoring(config / "scoring.yaml").weights["new_domain"]
        self._handlers: dict[str, Callable[[Job], None]] = {
            "dns": self._dns,
            "registration": self._registration,
            "urlscan": self._urlscan,
        }
        webhook = settings.webhook_url if settings.mode == "full" else None
        self._alerter = Alerter(fetcher, webhook, clock, monotonic)
        self._blocklists = Blocklists(
            fetcher, settings.safe_browsing_key, load_brands(config / "brands.yaml"), clock
        )
        self._can_scan = settings.mode == "full" and bool(settings.urlscan_key)

    # --- connection -------------------------------------------------------

    def connect(self) -> bool:
        case = self._casefile_factory()
        if not case.claim_investigator():
            case.close()
            return False
        self._case = case
        if self._can_scan:
            case.reopen_unsent_scans()
        return True

    def close(self) -> None:
        if self._case:
            self._case.close()
            self._case = None

    # --- lookups ----------------------------------------------------------

    def _dns(self, job: Job) -> None:
        result = self._resolver.look_up(parse_name(job.domain))
        checks = job.data.get("checks", 0)
        waits = CHECK_AGAIN.get("unregistered" if result.wildcard else result.status, ())
        again = self._clock() + waits[checks] if checks < len(waits) else None
        data = asdict(result) | {"checks": checks + 1}
        if (job.standing and not result.wildcard) or (job.status == "none" and result.addresses):
            self._case.reopen_scan(job.site_id)
        self._case.set_standing(job.site_id, "unregistered" if result.wildcard else None)
        self._case.save(job, result.status, data, again)

    def _registration(self, job: Job) -> None:
        try:
            found = registration.look_up(self._fetcher, parse_name(job.domain), self._registries)
        except RateLimited as error:
            # Each ending has its own registry, so only this site waits.
            raise FetchFailed(str(error)) from None
        points, reasons = 0, []
        if found.registered_at and job.logged_at - found.registered_at <= NEW_DOMAIN:
            days = max((job.logged_at - found.registered_at).days, 0)
            points = self._new_domain_points
            reasons = [f"Registered {days} day{'' if days == 1 else 's'} before its certificate"]
        self._case.set_extra(job.site_id, points, reasons)
        checks = job.data.get("checks", 0)
        waits = CHECK_AGAIN["none"] if found.status == "none" else ()
        again = self._clock() + waits[checks] if checks < len(waits) else None
        self._case.save(job, found.status, found.as_data() | {"checks": checks + 1}, again)

    def _urlscan(self, job: Job) -> None:
        key, now = self._settings.urlscan_key, self._clock()
        if job.status == "waiting":
            self._collect(job, key, now)
            return
        if job.standing:
            reason = "Not looked up, because the name is probably not registered"
            self._case.save(job, "none", {"reason": reason})
            return
        scan = urlscan.search(self._fetcher, job.domain, key)
        if scan:
            self._case.save(job, "done", asdict(scan))
        elif job.total < ALERT_AT:
            reason = f"No public scan in the last 30 days. New ones need a score of {ALERT_AT}"
            self._case.save(job, "none", {"reason": reason})
        elif not self._can_scan:
            why = "sending new scans is switched off" if key else "no urlscan key is set"
            reason = f"No public scan in the last 30 days, and {why}"
            self._case.save(job, "unavailable", {"reason": reason, "unsent": True})
        elif self._case.evidence(job.site_id)["dns"]["status"] == "none":
            reason = "No public scan in the last 30 days, and the name has no address to scan"
            self._case.save(job, "none", {"reason": reason})
        else:
            try:
                scan_id = urlscan.submit(self._fetcher, job.domain, key)
            except urlscan.Refused as error:
                self._case.save(job, "unavailable", {"reason": f"urlscan refused: {error}"})
                return
            log.info("site %d sent to urlscan", job.site_id)
            data = {"scan_id": scan_id, "sent_at": now.isoformat()}
            self._case.save(job, "waiting", data, now + FIRST_COLLECT)

    def _collect(self, job: Job, key: str | None, now: datetime) -> None:
        scan = urlscan.collect(self._fetcher, job.data["scan_id"], job.domain, key)
        if scan:
            self._case.save(job, "done", asdict(scan))
        elif now - datetime.fromisoformat(job.data["sent_at"]) > GIVE_UP_COLLECTING:
            reason = "urlscan did not finish the scan"
            self._case.save(job, "unavailable", job.data | {"reason": reason})
        else:
            self._case.save(job, "waiting", job.data, now + NEXT_COLLECT)

    def _investigate(self) -> bool:
        """Do one lookup. Returns False when there is nothing to do."""
        now = self._clock()
        waiting = {kind for kind, until in self._paused.items() if now < until}
        job = self._case.next_job(now, waiting | (set(KINDS) - set(self._handlers)))
        if job is None:
            return False
        try:
            self._handlers[job.kind](job)
            if job.kind == "urlscan":
                self._key_problem = ""
        except KeyRefused:
            self._key_problem = "urlscan refused the key, so page evidence waits until it is fixed"
            log.error(self._key_problem)
            self._paused[job.kind] = now + KEY_AGAIN
        except RateLimited as error:
            log.info("%s lookups pause for %d seconds: %s", job.kind, error.wait, error)
            self._paused[job.kind] = now + timedelta(seconds=error.wait)
        except FetchFailed as error:
            log.warning("%s for site %d: %s", job.kind, job.site_id, error)
            self._case.retry(job, self._clock(), str(error))
        except (ArithmeticError, AttributeError, LookupError, TypeError, ValueError) as error:
            # A service changed its reply. The site is tried again, and the rest carry on.
            log.warning("%s for site %d: %s", job.kind, job.site_id, type(error).__name__)
            self._case.retry(job, self._clock(), "The service sent an unexpected reply")
        return True

    # --- loop -------------------------------------------------------------

    def _report(self) -> None:
        now = self._monotonic()
        if self._reported is None or now - self._reported >= REPORT_EVERY:
            s = self._settings
            services = {
                "urlscan": bool(s.urlscan_key),
                "safe_browsing": bool(s.safe_browsing_key),
                "discord": bool(s.webhook_url),
            }
            found = (self._key_problem, self._alerter.problem, self._blocklists.problem)
            problems = ". ".join(filter(None, found))
            self._case.report(s.mode, problems, services)
            self._reported = now

    def tick(self) -> float:
        """Do one round of work. Returns how many seconds to wait before the next."""
        try:
            if self._case is None and not self.connect():
                log.warning("waiting for the previous database connection to end")
                return IDLE_SECONDS
            self._report()
            if self._settings.mode == "off":
                return OFF_SECONDS
            self._case.enqueue()
            busy = self._investigate()
            self._alerter.tick(self._case)
            self._blocklists.tick(self._case)
            return BUSY_SECONDS if busy else IDLE_SECONDS
        except DatabaseLost as error:
            log.warning("database connection lost, reconnecting: %s", error)
            self.close()
            return 2

    def run(self, stop: threading.Event) -> int:
        deadline = self._monotonic() + self.claim_seconds
        while self._case is None and not stop.is_set():
            try:
                if self.connect():
                    break
                if self._monotonic() >= deadline:
                    log.error("Another investigator is already running")
                    return 2
            except DatabaseLost as error:
                log.warning("waiting for the database: %s", error)
            stop.wait(1)
        log.info("investigator started, mode: %s", self._settings.mode)
        while not stop.is_set():
            stop.wait(self.tick())
        self.close()
        log.info("investigator stopped")
        return 0


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # These print full addresses, which may hold keys.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    settings = investigator_settings(os.environ)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    investigator = Investigator(
        settings,
        lambda: CaseFile(settings.database_url),
        Fetcher(settings.proxy_url, sleep=stop.wait, stop=stop),
        Path(os.environ.get("CONFIG_DIR", "config")),
        lambda: datetime.now(UTC),
    )
    return investigator.run(stop)


if __name__ == "__main__":
    sys.exit(main())
