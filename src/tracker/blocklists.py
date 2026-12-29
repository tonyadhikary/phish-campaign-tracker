"""Record when public blocklists first list a site, to compare with when the tracker found it."""

import logging
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlsplit

from tracker.casefile import CaseFile
from tracker.config import Brand
from tracker.fetch import Fetcher, FetchFailed, RateLimited

log = logging.getLogger("investigator")

GOOGLE = "https://safebrowsing.googleapis.com/v5/urls:search"
OPENPHISH = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
MAX_PER_REQUEST = 50
CHECK_FOR = timedelta(days=30)
CHECK_EVERY = timedelta(hours=1)
OPENPHISH_EVERY = timedelta(hours=6)
BETWEEN_REQUESTS = timedelta(seconds=10)
AFTER_FAILURE = timedelta(minutes=15)
SHORT_ALIAS = 4


def check_safe_browsing(
    fetcher: Fetcher, key: str, domains: Sequence[str]
) -> tuple[set[str], timedelta] | None:
    """Return the listed domains and how long to reuse the reply, or None if the key is refused."""
    query = urlencode([("urls", d) for d in domains] + [("alt", "json")])
    reply = fetcher.send(
        "GET", f"{GOOGLE}?{query}", headers={"X-Goog-Api-Key": key}, accept=(200, 400, 401, 403)
    )
    if reply.status != 200:
        return None
    data = reply.json()
    try:
        # A listing may name the site itself or a parent, such as "example.com/".
        hosts = {re.sub(r"^\w+://", "", t["url"]).split("/")[0] for t in data.get("threats", [])}
        reuse = timedelta(seconds=float(data.get("cacheDuration", "0s").removesuffix("s")))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise FetchFailed(f"{reply.host}: unexpected reply") from None
    return {d for d in domains if any(d == h or d.endswith("." + h) for h in hosts if h)}, reuse


def read_openphish(body: bytes, brands: Sequence[Brand]) -> dict[str, bool]:
    """Return host names only, and whether the address mentions a protected brand."""
    aliases = {a for b in brands for a in b.aliases}
    found: dict[str, bool] = {}
    for line in body.decode("utf-8", "replace").lower().splitlines():
        try:
            parts = urlsplit(line.strip())
            host = parts.hostname
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not host or len(host) > 253:
            continue
        words = set(re.split(r"[^a-z0-9]+", line))
        mentions = any(a in words if len(a) <= SHORT_ALIAS else a in line for a in aliases)
        found[host] = found.get(host, False) or mentions
    return found


class Blocklists:
    def __init__(
        self,
        fetcher: Fetcher,
        google_key: str | None,
        brands: Sequence[Brand],
        clock: Callable[[], datetime],
    ):
        self._fetcher = fetcher
        self._key = google_key
        self._brands = brands
        self._clock = clock
        self._not_before: dict[str, datetime] = {}
        self.problem = ""

    def tick(self, case: CaseFile) -> None:
        """Make at most one request to each list."""
        now = self._clock()
        for source, check in (("google", self._google), ("openphish", self._openphish)):
            if source in self._not_before and now < self._not_before[source]:
                continue
            self._not_before[source] = now + BETWEEN_REQUESTS
            try:
                check(case, now)
            except FetchFailed as error:
                log.warning("blocklist check failed: %s", error)
                wait = timedelta(seconds=error.wait) if isinstance(error, RateLimited) else None
                self._not_before[source] = now + (wait or AFTER_FAILURE)
                case.record_blocklist_run(source, now, ok=False)

    def _google(self, case: CaseFile, now: datetime) -> None:
        if not self._key or self.problem:
            return
        sites = case.due_for_blocklist("google", now, now - CHECK_FOR, MAX_PER_REQUEST)
        if not sites:
            return
        answer = check_safe_browsing(self._fetcher, self._key, list(sites))
        if answer is None:
            self.problem = "Google Safe Browsing refused the key, so its checks have stopped"
            log.error(self.problem)
            case.record_blocklist_run("google", now, ok=False)
            return
        listed, reuse = answer
        case.save_blocklist(
            "google", now, now + max(CHECK_EVERY, reuse), {sites[d]: d in listed for d in sites}
        )

    def _openphish(self, case: CaseFile, now: datetime) -> None:
        last = case.last_blocklist_run("openphish")
        if last and now - last < OPENPHISH_EVERY:
            return
        reply = self._fetcher.send("GET", OPENPHISH)
        case.save_openphish(read_openphish(reply.body, self._brands), now)
