import copy
import json
from datetime import UTC, datetime

import httpx
import pytest
from conftest import json_reply

from tracker.domains import parse_name
from tracker.fetch import FetchFailed
from tracker.registration import look_up

REGISTRIES = {"com": "https://registry.test/rdap/", "in": "https://registry.test/in/"}
# The layout of a real reply, with made-up names and contact details.
REPLY = {
    "objectClassName": "domain",
    "ldhName": "PAYTM-KYC.COM",
    "events": [
        {"eventAction": "expiration", "eventDate": "2027-12-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2026-12-01T10:30:00Z"},
    ],
    "nameservers": [{"ldhName": "NS2.EXAMPLE.NET."}, {"ldhName": "ns1.example.net"}],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Reg Ltd"]],
            ],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.test"]]],
                }
            ],
        },
        {
            "roles": ["registrant"],
            "vcardArray": [
                "vcard",
                [
                    ["fn", {}, "text", "Private Person"],
                    ["email", {}, "text", "private@person.test"],
                    ["tel", {}, "uri", "tel:+91.5550100"],
                ],
            ],
        },
    ],
}


def ask(web, reply=None, domain="login.paytm-kyc.com"):
    web.on("registry.test", lambda r: copy.deepcopy(REPLY) if reply is None else reply)
    return look_up(web.fetcher(), parse_name(domain), REGISTRIES)


def test_dates_registrar_and_nameservers(web):
    r = ask(web)
    assert str(web.requests[0].url) == "https://registry.test/rdap/domain/paytm-kyc.com"
    assert (r.status, r.registrar) == ("done", "Reg Ltd")
    assert r.registered_at == datetime(2026, 12, 1, 10, 30, tzinfo=UTC)
    assert r.expires_at == datetime(2027, 12, 1, tzinfo=UTC)
    assert r.nameservers == ("ns1.example.net", "ns2.example.net")


def test_personal_details_are_never_kept(web):
    saved = json.dumps(ask(web).as_data())
    for private in ("Private Person", "private@person", "5550100", "abuse@"):
        assert private not in saved


def test_ending_with_two_parts(web):
    ask(web, domain="paytm-kyc.co.in")
    assert str(web.requests[0].url) == "https://registry.test/in/domain/paytm-kyc.co.in"


@pytest.mark.parametrize(
    "domain, reason",
    [
        ("sbi.workers.dev", "Hosted on a shared platform (workers.dev)"),
        ("sbi-kyc.ph", "The .ph registry offers no public lookup"),
    ],
)
def test_unavailable_without_asking(web, domain, reason):
    r = ask(web, domain=domain)
    assert (r.status, r.reason) == ("unavailable", reason)
    assert web.requests == []


def test_not_found(web):
    r = ask(web, httpx.Response(404, stream=httpx.ByteStream(b"")))
    assert (r.status, r.reason) == ("none", "The registry has no record of this name")


def test_missing_details_are_allowed(web):
    r = ask(web, {"objectClassName": "domain"})
    assert (r.status, r.registered_at, r.registrar, r.nameservers) == ("done", None, None, ())


@pytest.mark.parametrize("reply", [[], "text", {"events": 5}, {"entities": [5]}])
def test_strange_replies_are_failures(web, reply):
    with pytest.raises(FetchFailed):
        ask(web, json_reply(reply))
