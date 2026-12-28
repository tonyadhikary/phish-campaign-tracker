import pytest

from tracker.domains import defang, parse_name


def test_cleans_wildcard_and_www():
    assert parse_name("*.Paytm-KYC.top").full == "paytm-kyc.top"
    assert parse_name("www.paytm-kyc.top").full == "paytm-kyc.top"


def test_splits_indian_suffix():
    d = parse_name("login.sbi-kyc.co.in")
    assert (d.registered, d.suffix, d.subdomain) == ("sbi-kyc.co.in", "co.in", "login")
    assert d.words == ("login", "sbi", "kyc")
    assert d.registered_words == ("sbi", "kyc")


def test_shared_host_keeps_customer_name():
    assert parse_name("paytm-login.vercel.app").registered == "paytm-login.vercel.app"


def test_decodes_international_name():
    raw = "p\u0430ytm.com".encode("idna").decode()
    assert parse_name(raw).unicode == "p\u0430ytm.com"


def test_undecodable_punycode_is_kept_as_written():
    assert parse_name("xn--a.com").unicode == "xn--a.com"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "com",
        "a\x00b.com",
        "<script>.com",
        "a..com",
        "x" * 64 + ".com",
        "a." * 130 + "com",
        "192.168.1.1",
        "xn--\u00ff.com",
        "paytm.com\n",
    ],
)
def test_rejects_junk(raw):
    assert parse_name(raw) is None


def test_defang():
    assert defang("a.paytm.top") == "hxxps://a[.]paytm[.]top"
