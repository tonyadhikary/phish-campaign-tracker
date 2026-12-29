import json

import httpx
import pytest
from conftest import json_reply

from tracker.fetch import FetchFailed
from tracker.urlscan import Refused, collect, search, submit

ID = "01a2c247-0c69-724b-abdc-9d3e49b8c9d8"
PAGE = {
    "domain": "sbi-kyc.com",
    "title": "Sign in",
    "ip": "192.0.2.1",
    "server": "nginx",
    "asnname": "EXAMPLE, US",
    "status": "200",
}
FOUND = {"_id": ID, "task": {"uuid": ID, "time": "2026-12-29T10:00:00.000Z"}, "page": PAGE}


def test_search_returns_newest_scan(web):
    web.on("urlscan.io", lambda r: {"results": [FOUND], "total": 1})
    scan = search(web.fetcher(), "sbi-kyc.com", None)
    assert (scan.scan_id, scan.title, scan.http_status) == (ID, "Sign in", "200")
    [request] = web.requests
    assert '"sbi-kyc.com"' in request.url.params["q"]
    assert "now-30d" in request.url.params["q"]
    assert "api-key" not in request.headers


def test_search_finds_nothing(web):
    web.on("urlscan.io", lambda r: {"results": [], "total": 0})
    assert search(web.fetcher(), "sbi-kyc.com", "key-1") is None
    assert web.requests[0].headers["api-key"] == "key-1"


def test_submits_only_the_bare_name(web):
    web.on("urlscan.io", lambda r: {"uuid": ID})
    assert submit(web.fetcher(), "sbi-kyc.com", "key-1") == ID
    [request] = web.requests
    assert request.method == "POST"
    assert json.loads(request.read()) == {"url": "https://sbi-kyc.com", "visibility": "public"}


def test_refused_scan_gives_the_reason(web):
    web.on("urlscan.io", lambda r: json_reply({"message": "DNS Error"}, 400))
    with pytest.raises(Refused, match="DNS Error"):
        submit(web.fetcher(), "sbi-kyc.com", "key-1")


def test_scan_number_must_be_genuine(web):
    web.on("urlscan.io", lambda r: {"uuid": "../../other"})
    with pytest.raises(FetchFailed):
        submit(web.fetcher(), "sbi-kyc.com", "key-1")


def test_unfinished_scan(web):
    web.on("urlscan.io", lambda r: httpx.Response(404, stream=httpx.ByteStream(b"{}")))
    assert collect(web.fetcher(), ID, "sbi-kyc.com", "key-1") is None


def test_finished_scan_has_a_verdict(web):
    result = {"task": FOUND["task"], "page": PAGE, "verdicts": {"overall": {"malicious": True}}}
    web.on("urlscan.io", lambda r: result)
    assert collect(web.fetcher(), ID, "sbi-kyc.com", "key-1").malicious is True


def test_oversized_result_falls_back_to_the_summary(web):
    def answer(request):
        if "/result/" in request.url.path:
            return httpx.Response(200, stream=httpx.ByteStream(b"x" * 5_000_001))
        return {"results": [FOUND]}

    web.on("urlscan.io", answer)
    assert collect(web.fetcher(), ID, "sbi-kyc.com", "key-1").title == "Sign in"


def test_missing_details_are_allowed(web):
    web.on("urlscan.io", lambda r: {"results": [{"_id": ID}]})
    scan = search(web.fetcher(), "sbi-kyc.com", None)
    assert (scan.title, scan.address, scan.malicious) == (None, None, None)


@pytest.mark.parametrize("reply", [[], {"results": 5}, {"results": [5]}, {"results": [{}]}])
def test_strange_replies_are_failures(web, reply):
    web.on("urlscan.io", lambda r: json_reply(reply))
    with pytest.raises(FetchFailed):
        search(web.fetcher(), "sbi-kyc.com", None)
