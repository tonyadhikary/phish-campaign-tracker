"""Send suspected sites and source problems to Discord."""

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from tracker.casefile import CaseFile
from tracker.domains import defang
from tracker.fetch import Fetcher, FetchFailed, RateLimited
from tracker.health import assess

log = logging.getLogger("investigator")

LOCAL_PAGE = "http://127.0.0.1:8080/sites/"
MAX_MESSAGE = 2000
GAP_SECONDS = 30
MAX_PER_HOUR = 10
AFTER_FAILURE = 300
OLD = timedelta(hours=24)
MAX_WAIT_FOR_EVIDENCE = timedelta(minutes=30)
SOURCE_CHECK = timedelta(minutes=5)


def _plain(text: object, limit: int = 200) -> str:
    """Remove anything Discord would format, turn into a mention, or make clickable."""
    text = re.sub(r"[`*_~|<>@#\\\[\]]", "", str(text))
    return re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)[:limit]


def _message(text: str) -> dict:
    return {"content": text[:MAX_MESSAGE], "allowed_mentions": {"parse": []}}


def site_message(site: dict, evidence: dict[str, dict]) -> dict:
    lines = [
        f"**Suspected imitation of {_plain(site['brand'])}** (score {site['total']})",
        f"`{defang(site['domain'])}`",
    ]
    lines += [f"- {_plain(r)}" for r in (site["reasons"] + site["extra_reasons"])[:6]]
    networks = evidence.get("dns", {}).get("data", {}).get("networks") or []
    if networks:
        lines.append(f"Network: {_plain(networks[0].get('owner') or 'unknown')}")
    registrar = evidence.get("registration", {}).get("data", {}).get("registrar")
    if registrar:
        lines.append(f"Registrar: {_plain(registrar)}")
    lines.append(f"Evidence, on the laptop running the tracker: {LOCAL_PAGE}{site['id']}")
    lines.append("This is a reason to look closer, not proof. Do not open the address.")
    return _message("\n".join(lines))


class Alerter:
    def __init__(
        self,
        fetcher: Fetcher,
        webhook_url: str | None,
        clock: Callable[[], datetime],
        monotonic: Callable[[], float],
    ):
        self._fetcher = fetcher
        self._webhook = webhook_url
        self._clock = clock
        self._monotonic = monotonic
        self._not_before = 0.0
        self._checked: datetime | None = None
        self._quiet: set[str] = set()
        self._news: list[tuple[str, str]] = []
        self._started = clock()
        self.problem = ""

    def tick(self, case: CaseFile) -> None:
        """Send at most one message."""
        if not self._webhook or self.problem:
            return
        self._check_sources(case)
        if self._monotonic() < self._not_before:
            return
        now = self._clock()
        if not case.alerts_started():
            self._summary(case, now)
        elif self._news:
            self._source(case, now)
        elif case.alerts_since(now - timedelta(hours=1)) < MAX_PER_HOUR:
            # Sites found while the investigator was not running get the same time for evidence.
            waited_since = now - MAX_WAIT_FOR_EVIDENCE
            if waited_since < self._started:
                waited_since = datetime.min.replace(tzinfo=UTC)
            site = case.next_alert(waited_since)
            if site and self._send(site_message(site, case.evidence(site["id"]))):
                case.record_alert("site", now, site_id=site["id"])

    def _summary(self, case: CaseFile, now: datetime) -> None:
        old = case.count_unsent(now - OLD)
        text = "The tracker is connected. New suspected sites will appear here."
        if old:
            text += f" {old} earlier ones are on the local page and will not be sent."
        if self._send(_message(text)):
            case.start_alerts(now, now - OLD)

    # --- sources ----------------------------------------------------------

    def _check_sources(self, case: CaseFile) -> None:
        """A source is reported only after two bad checks in a row, 5 minutes apart."""
        now = self._clock()
        if self._checked and now - self._checked < SOURCE_CHECK:
            return
        if self._checked and now - self._checked > 2 * SOURCE_CHECK:
            self._quiet.clear()  # the laptop was asleep, so start counting again
        self._checked = now
        quiet = set()
        self._news = []
        for family in assess(case.health_rows(), now):
            reported = case.last_source_alert(family.family) == "quiet"
            if family.status == "quiet":
                quiet.add(family.family)
                if family.family in self._quiet and not reported:
                    self._news.append(("quiet", family.family))
            elif family.status in ("ok", "catching_up") and reported:
                self._news.append(("recovered", family.family))
        self._quiet = quiet

    def _source(self, case: CaseFile, now: datetime) -> None:
        kind, family = self._news[0]
        text = {
            "quiet": f"**{family} has gone quiet.** No data has arrived for over 5 minutes.",
            "recovered": f"{family} is delivering data again.",
        }[kind]
        if self._send(_message(text)):
            case.record_alert(kind, now, subject=family)
            self._news.pop(0)

    # --- sending ----------------------------------------------------------

    def _send(self, body: dict) -> bool:
        """Returns True only when Discord confirms the message."""
        separator = "&" if "?" in self._webhook else "?"
        url = f"{self._webhook}{separator}wait=true"
        now = self._monotonic()
        try:
            reply = self._fetcher.send("POST", url, json=body, accept=(200, 401, 404))
        except RateLimited as error:
            self._not_before = now + error.wait
            return False
        except FetchFailed as error:
            log.warning("alert not sent: %s", error)
            self._not_before = now + AFTER_FAILURE
            return False
        if reply.status != 200:
            self.problem = "Discord no longer accepts the webhook, so alerts have stopped"
            log.error(self.problem)
            return False
        self._not_before = now + GAP_SECONDS
        return True
