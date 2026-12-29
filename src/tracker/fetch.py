"""Outbound requests with size limits and polite retries."""

import json as jsonlib
import math
import threading
import time
import zlib
from collections.abc import Callable, Collection
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

MAX_BODY = 5_000_000
ATTEMPTS = 5
MAX_WAIT = 60
RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}


class FetchFailed(Exception):
    """The request did not succeed. Nothing should be skipped because of it."""


class BadBody(FetchFailed):
    """The server answered, but the content itself is unusable."""


class KeyRefused(Exception):
    """The service does not accept our key. No single site is at fault."""


class RateLimited(FetchFailed):
    """The service asked for a pause."""

    def __init__(self, message: str, wait: float):
        super().__init__(message)
        self.wait = wait


@dataclass(frozen=True)
class Reply:
    host: str
    status: int
    headers: httpx.Headers
    body: bytes

    def json(self):
        try:
            return jsonlib.loads(self.body)
        except (ValueError, RecursionError):
            raise BadBody(f"{self.host}: the reply is not readable") from None


class _Retry(Exception):
    def __init__(self, message: str, wait: float | None = None):
        super().__init__(message)
        self.wait = wait


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("Retry-After", "")
    return min(int(value), MAX_WAIT) if value.isdigit() else None


def _pause(response: httpx.Response) -> float:
    for name in ("X-Rate-Limit-Reset-After", "Retry-After"):
        try:
            wait = float(response.headers.get(name, ""))
        except ValueError:
            continue
        if math.isfinite(wait):
            return min(max(wait, 1), 86_400)
    return MAX_WAIT


def _read_limited(response: httpx.Response) -> bytes:
    # Unpacked in bounded steps, so a tiny file cannot expand to fill the memory.
    zipped = response.headers.get("Content-Encoding", "").lower() == "gzip"
    unpacker = zlib.decompressobj(wbits=31) if zipped else None
    body = bytearray()
    for chunk in response.iter_raw():
        body += unpacker.decompress(chunk, MAX_BODY + 1 - len(body)) if unpacker else chunk
        if len(body) > MAX_BODY:
            raise BadBody(f"{response.url.host}: response is too large")
    if unpacker and not unpacker.eof:
        raise zlib.error("response was cut short")
    return bytes(body)


class Fetcher:
    def __init__(
        self,
        proxy_url: str | None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        stop: threading.Event | None = None,
    ):
        self._sleep = sleep
        self._stop = stop or threading.Event()
        self._client = httpx.Client(
            proxy=proxy_url,
            transport=transport,
            timeout=10,
            limits=httpx.Limits(keepalive_expiry=60),
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": "phish-campaign-tracker (student project)",
                "Accept-Encoding": "gzip",
            },
        )

    def get(self, url: str) -> bytes:
        for attempt in range(ATTEMPTS):
            try:
                return self._get_once(url)
            except (_Retry, httpx.TransportError, zlib.error) as error:
                if attempt == ATTEMPTS - 1 or self._stop.is_set():
                    kind = BadBody if isinstance(error, zlib.error) else FetchFailed
                    raise kind(f"{url}: {error}") from error
                wait = error.wait if isinstance(error, _Retry) else None
                self._sleep(2**attempt if wait is None else wait)
        raise AssertionError("unreachable")

    def _get_once(self, url: str) -> bytes:
        with self._client.stream("GET", url) as response:
            if response.status_code in RETRY_STATUSES:
                raise _Retry(f"status {response.status_code}", _retry_after(response))
            if response.status_code != 200:
                raise FetchFailed(f"{url}: status {response.status_code}")
            return _read_limited(response)

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: object | None = None,
        accept: Collection[int] = (200,),
    ) -> Reply:
        """Make one request. Addresses and headers may hold keys, so errors name only the host."""
        host = urlsplit(url).hostname
        try:
            with self._client.stream(method, url, headers=headers, json=json) as response:
                if response.status_code == 429:
                    raise RateLimited(f"{host}: too many requests", _pause(response))
                if response.status_code not in accept:
                    raise FetchFailed(f"{host}: status {response.status_code}")
                return Reply(host, response.status_code, response.headers, _read_limited(response))
        except (httpx.HTTPError, httpx.InvalidURL, zlib.error) as error:
            # "from None" drops the original error, which can hold the full address.
            raise FetchFailed(f"{host}: {type(error).__name__}") from None
