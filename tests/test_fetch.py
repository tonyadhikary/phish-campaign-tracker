import gzip
import threading

import httpx
import pytest

from tracker.fetch import BadBody, Fetcher, FetchFailed

URL = "https://log.example/checkpoint"


def body(content, status=200, headers=None):
    return httpx.Response(status, headers=headers, stream=httpx.ByteStream(content))


class Server:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = 0
        self.sleeps = []

    def __call__(self, request):
        self.calls += 1
        reply = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def fetcher(self):
        return Fetcher(None, transport=httpx.MockTransport(self), sleep=self.sleeps.append)


def test_retries_429_using_retry_after():
    server = Server(httpx.Response(429, headers={"Retry-After": "7"}), body(b"ok"))
    assert server.fetcher().get(URL) == b"ok"
    assert server.sleeps == [7]


def test_retry_after_is_capped():
    server = Server(httpx.Response(429, headers={"Retry-After": "9999"}), body(b"ok"))
    server.fetcher().get(URL)
    assert server.sleeps == [60]


def test_retry_after_date_falls_back_to_backoff():
    server = Server(
        httpx.Response(429, headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}),
        body(b"ok"),
    )
    assert server.fetcher().get(URL) == b"ok"
    assert server.sleeps == [1]


@pytest.mark.parametrize("reply", [httpx.Response(503), httpx.ConnectError("offline")])
def test_backoff_then_fails(reply):
    server = Server(reply)
    with pytest.raises(FetchFailed):
        server.fetcher().get(URL)
    assert server.calls == 5
    assert server.sleeps == [1, 2, 4, 8]


def test_rejects_oversized_body():
    bomb = gzip.compress(b"\0" * 50_000_000)
    server = Server(body(bomb, headers={"Content-Encoding": "gzip"}))
    with pytest.raises(BadBody, match="too large"):
        server.fetcher().get(URL)
    assert server.calls == 1


def test_does_not_follow_redirects():
    server = Server(httpx.Response(302, headers={"Location": "https://evil.example/"}))
    with pytest.raises(FetchFailed):
        server.fetcher().get(URL)
    assert server.calls == 1


def test_missing_page_is_not_retried():
    server = Server(httpx.Response(404))
    with pytest.raises(FetchFailed, match="404"):
        server.fetcher().get(URL)
    assert server.calls == 1


def test_unpacks_gzip():
    server = Server(body(gzip.compress(b"names"), headers={"Content-Encoding": "gzip"}))
    assert server.fetcher().get(URL) == b"names"


def test_cut_short_download_is_retried():
    zipped = gzip.compress(b"names" * 100)
    headers = {"Content-Encoding": "gzip"}
    server = Server(body(zipped[:-9], headers=headers), body(zipped, headers=headers))
    assert server.fetcher().get(URL) == b"names" * 100


def test_unreadable_body_is_reported_as_bad_content():
    server = type("S", (Server,), {"__call__": lambda self, r: self.reply()})()
    server.reply = lambda: body(b"not gzip", headers={"Content-Encoding": "gzip"})
    with pytest.raises(BadBody):
        server.fetcher().get(URL)


def test_stopping_ends_retries():
    server = Server(httpx.Response(503))
    stop = threading.Event()
    stop.set()
    fetcher = Fetcher(None, httpx.MockTransport(server), server.sleeps.append, stop)
    with pytest.raises(FetchFailed):
        fetcher.get(URL)
    assert server.calls == 1
