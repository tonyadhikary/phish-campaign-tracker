"""Page evidence from urlscan.io, which visits the site so the laptop does not."""

import uuid
from dataclasses import dataclass
from urllib.parse import urlencode

from tracker.fetch import BadBody, Fetcher, FetchFailed, KeyRefused, Reply

API = "https://urlscan.io/api/v1"
RECENT = "now-30d"


class Refused(Exception):
    """urlscan will not scan this site."""


@dataclass(frozen=True)
class Scan:
    scan_id: str
    scanned_at: str | None
    title: str | None
    final_domain: str | None
    address: str | None
    server: str | None
    owner: str | None
    http_status: str | None
    malicious: bool | None


def _headers(key: str | None) -> dict[str, str]:
    return {"API-Key": key} if key else {}


def _send(
    fetcher: Fetcher, method: str, url: str, key: str | None, accept: tuple[int, ...], json=None
) -> Reply:
    also = (400, 401, 403) if key else ()
    reply = fetcher.send(method, url, headers=_headers(key), json=json, accept=accept + also)
    if reply.status in (401, 403) or (reply.status == 400 and b"api key" in reply.body.lower()):
        raise KeyRefused
    if reply.status not in accept:
        raise FetchFailed(f"{reply.host}: status {reply.status}")
    return reply


def _scan(item: dict, scan_id: str) -> Scan:
    page, task = item.get("page") or {}, item.get("task") or {}

    def text(name: str) -> str | None:
        return None if page.get(name) is None else str(page[name])

    verdict = ((item.get("verdicts") or {}).get("overall") or {}).get("malicious")
    return Scan(
        scan_id=str(uuid.UUID(scan_id)),
        scanned_at=task.get("time"),
        title=text("title"),
        final_domain=text("domain"),
        address=text("ip"),
        server=text("server"),
        owner=text("asnname"),
        http_status=text("status"),
        malicious=verdict if isinstance(verdict, bool) else None,
    )


def search(fetcher: Fetcher, domain: str, key: str | None) -> Scan | None:
    """Return the newest public scan from the last 30 days."""
    query = f'(task.domain:"{domain}" OR page.domain:"{domain}") AND date:>{RECENT}'
    url = f"{API}/search/?{urlencode({'q': query, 'size': 1})}"
    data = _send(fetcher, "GET", url, key, (200,)).json()
    try:
        results = data["results"]
        return _scan(results[0], results[0]["_id"]) if results else None
    except (AttributeError, KeyError, TypeError, ValueError):
        raise FetchFailed("urlscan.io: unexpected reply") from None


def submit(fetcher: Fetcher, domain: str, key: str) -> str:
    """Ask for a new public scan. Only the bare name is sent."""
    body = {"url": f"https://{domain}", "visibility": "public"}
    reply = _send(fetcher, "POST", f"{API}/scan/", key, (200, 400), body)
    data = reply.json()
    try:
        if reply.status == 400:
            raise Refused(str(data.get("message") or "no reason given"))
        return str(uuid.UUID(data["uuid"]))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise FetchFailed("urlscan.io: unexpected reply") from None


def collect(fetcher: Fetcher, scan_id: str, domain: str, key: str | None) -> Scan | None:
    """Return a finished scan, or None while urlscan is still working on it."""
    try:
        reply = _send(fetcher, "GET", f"{API}/result/{scan_id}/", key, (200, 404))
    except BadBody:
        # Some results are very large. The search summary holds enough.
        return search(fetcher, domain, key)
    if reply.status == 404:
        return None
    try:
        return _scan(reply.json(), scan_id)
    except (AttributeError, TypeError, ValueError):
        raise FetchFailed("urlscan.io: unexpected reply") from None
