import gzip
import threading
import traceback

import httpx
import pytest

from tracker.fetch import BadBody, Fetcher, FetchFailed, RateLimited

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


PRIVATE = "https://discord.com/api/webhooks/1/hush-4711"


@pytest.mark.parametrize(
    "reply", [httpx.Response(500), httpx.Response(404), httpx.ConnectError("no hush-4711 route")]
)
def test_send_errors_never_contain_the_secret_address(reply, caplog):
    with pytest.raises(FetchFailed) as error:
        Server(reply).fetcher().send("POST", PRIVATE, json={"content": "hi"})
    shown = "".join(traceback.format_exception(error.value)) + caplog.text
    assert "discord.com" in str(error.value)
    assert "hush-4711" not in shown


def test_send_returns_status_headers_and_json():
    seen = []

    def server(request):
        seen.append(request)
        return httpx.Response(200, headers={"X-Left": "3"}, stream=httpx.ByteStream(b'{"a": 1}'))

    fetcher = Fetcher(None, transport=httpx.MockTransport(server))
    reply = fetcher.send("POST", URL, headers={"API-Key": "k"}, json={"url": "x"})
    assert (reply.status, reply.headers["x-left"], reply.json()) == (200, "3", {"a": 1})
    assert seen[0].headers["api-key"] == "k"
    assert seen[0].read() == b'{"url":"x"}'


def test_send_allows_expected_statuses():
    assert Server(body(b"", 404)).fetcher().send("GET", URL, accept={200, 404}).status == 404


@pytest.mark.parametrize(
    "headers, wait",
    [({"X-Rate-Limit-Reset-After": "46"}, 46), ({"Retry-After": "1.5"}, 1.5), ({}, 60)],
)
def test_send_reports_how_long_to_wait_without_waiting(headers, wait):
    server = Server(httpx.Response(429, headers=headers))
    with pytest.raises(RateLimited) as error:
        server.fetcher().send("GET", URL)
    assert error.value.wait == wait
    assert (server.calls, server.sleeps) == (1, [])


def test_send_does_not_follow_redirects():
    server = Server(httpx.Response(302, headers={"Location": "https://other.example/"}))
    with pytest.raises(FetchFailed):
        server.fetcher().send("GET", URL)
    assert server.calls == 1


def test_send_rejects_unreadable_json():
    with pytest.raises(BadBody):
        Server(body(b"<html>")).fetcher().send("GET", URL).json()


def test_posting_is_not_repeated_after_a_lost_reply():
    # The first request may have arrived, so sending again could post twice.
    server = Server(httpx.ReadTimeout("slow"))
    with pytest.raises(FetchFailed):
        server.fetcher().send("POST", URL, json={})
    assert server.calls == 1


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_strange_pause_becomes_a_normal_one(value):
    from tracker.fetch import _pause

    assert 1 <= _pause(httpx.Response(429, headers={"Retry-After": value})) <= 86_400
