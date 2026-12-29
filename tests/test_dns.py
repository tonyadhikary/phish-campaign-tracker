import httpx
import pytest
from conftest import json_reply

from tracker.dns import Resolver
from tracker.domains import parse_name
from tracker.fetch import FetchFailed

DNS = "cloudflare-dns.com"
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "TXT": 16, "AAAA": 28}


def zone(records, made_up=(), status=None):
    """records: (name, type) -> values. Unknown names get the made-up answer."""

    def answer(request):
        name, kind = request.url.params["name"], request.url.params["type"]
        if status:
            return {"Status": status}
        known = {n for n, _ in records}
        values = records.get((name, kind), [])
        if name not in known and kind == "A" and "cymru" not in name:
            values = made_up
        answers = []
        for v in values:
            t, v = v if isinstance(v, tuple) else (kind, v)
            answers.append({"name": name, "type": TYPES[t], "data": v})
        return {"Status": 0 if answers or name in known else 3, "Answer": answers}

    return answer


def look_up(web, domain, records, **options):
    web.on(DNS, zone(records, **options))
    return Resolver(web.fetcher()).look_up(parse_name(domain))


OWNER = {
    ("9.0.8.8.origin.asn.cymru.com", "TXT"): [
        '"64500 64501 | 8.8.0.0/24 | US | arin | 2023-12-28"'
    ],
    ("AS64500.asn.cymru.com", "TXT"): ['"64500 | US | arin | 2000-03-30 | EXAMPLE - Example, US"'],
}
SITE = {("sbi.test-site.ph", "A"): ["8.8.0.9"], ("sbi.test-site.ph", "AAAA"): []}


def test_address_owner_and_nameservers(web):
    result = look_up(
        web,
        "sbi.shop.com",
        OWNER
        | {
            ("sbi.shop.com", "A"): [("CNAME", "edge.example.net."), ("A", "8.8.0.9")],
            ("shop.com", "NS"): ["NS1.example.net."],
        },
    )
    assert result.status == "done"
    assert result.addresses == ("8.8.0.9",)
    assert result.cname == "edge.example.net"
    assert result.nameservers == ("ns1.example.net",)
    [network] = result.networks
    assert (network.asn, network.owner) == (64500, "EXAMPLE - Example, US")
    assert (network.prefix, network.country) == ("8.8.0.0/24", "US")
    assert not result.wildcard


def test_registry_wildcard_is_not_a_registered_site(web):
    assert look_up(web, "sbi.test-site.ph", OWNER | SITE, made_up=["8.8.0.9"]).wildcard


def test_same_address_with_own_nameservers_is_registered(web):
    records = OWNER | SITE | {("test-site.ph", "NS"): ["ns1.example.net."]}
    assert not look_up(web, "sbi.test-site.ph", records, made_up=["8.8.0.9"]).wildcard


def test_different_address_from_made_up_name_is_registered(web):
    assert not look_up(web, "sbi.test-site.ph", OWNER | SITE, made_up=["8.8.0.1"]).wildcard


def test_shared_platforms_are_never_called_unregistered(web):
    records = OWNER | {("sbi.workers.dev", "A"): ["8.8.0.9"]}
    assert not look_up(web, "sbi.workers.dev", records, made_up=["8.8.0.9"]).wildcard


def test_made_up_answer_is_remembered(web):
    web.on(DNS, zone(OWNER | SITE, made_up=["8.8.0.9"]))
    resolver = Resolver(web.fetcher())
    for _ in range(3):
        resolver.look_up(parse_name("sbi.test-site.ph"))
    names = [r.url.params["name"] for r in web.requests if r.url.params["type"] == "A"]
    assert len([n for n in names if n != "sbi.test-site.ph"]) == 1


def test_private_addresses_are_kept_but_not_looked_up(web):
    result = look_up(web, "a.com", {("a.com", "A"): ["10.0.0.5"], ("a.com", "NS"): ["n.example."]})
    assert result.addresses == ("10.0.0.5",)
    assert result.networks == ()
    assert not [r for r in web.requests if "cymru" in r.url.params["name"]]


def test_ipv6_owner(web):
    name = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2"
    records = {
        ("a.com", "AAAA"): ["2001:4860:4860::8888"],
        ("a.com", "NS"): ["n.example."],
        (name + ".origin6.asn.cymru.com", "TXT"): ['"64500 | 2001:4860::/32 | US | arin | x"'],
    }
    [network] = look_up(web, "a.com", records).networks
    assert (network.prefix, network.owner) == ("2001:4860::/32", "")


def test_no_address(web):
    assert look_up(web, "a.com", {}).status == "none"


def test_server_failure_is_not_the_same_as_no_address(web):
    with pytest.raises(FetchFailed):
        look_up(web, "a.com", {}, status=2)


def test_many_addresses_are_limited(web):
    records = {("a.com", "A"): [f"10.0.0.{i}" for i in range(99)], ("a.com", "NS"): ["n.example."]}
    assert len(look_up(web, "a.com", records).addresses) == 20


@pytest.mark.parametrize(
    "bad", [[], {"Status": 0, "Answer": [{"type": 1}]}, {"Status": 0, "Answer": 5}]
)
def test_strange_replies_are_failures(web, bad):
    web.on(DNS, lambda request: json_reply(bad))
    with pytest.raises(FetchFailed):
        Resolver(web.fetcher()).look_up(parse_name("a.com"))


def test_addresses_are_kept_when_the_owner_is_unavailable(web):
    def answer(request):
        if request.url.params["type"] == "TXT":
            return httpx.Response(500)
        if request.url.params["type"] == "A":
            return {"Status": 0, "Answer": [{"type": 1, "data": "8.8.8.8"}]}
        return {"Status": 0}

    web.on("cloudflare-dns.com", answer)
    result = Resolver(web.fetcher()).look_up(parse_name("paytm-kyc.workers.dev"))
    assert (result.addresses, result.networks) == (("8.8.8.8",), ())
