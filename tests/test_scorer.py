import time
from pathlib import Path

import pytest

from tracker.config import load_brands, load_scoring
from tracker.domains import parse_name
from tracker.scorer import Scorer

CONFIG = Path(__file__).parent.parent / "config"
scorer = Scorer(load_brands(CONFIG / "brands.yaml"), load_scoring(CONFIG / "scoring.yaml"))


@pytest.mark.parametrize(
    "raw, value, brand",
    [
        ("paytm-kyc-update.top", 85, "Paytm"),
        ("sbi-kyc-verify.com", 70, "SBI"),
        ("paytrn-login.com", 70, "Paytm"),
        ("hdfcbnak.com", 50, "HDFC Bank"),
        ("irctcbooking.com", 65, "IRCTC"),
        ("irctcfans.com", 35, "IRCTC"),
        ("on1inesbi.com", 50, "SBI"),
        ("paytmm-login.com", 55, "Paytm"),
        ("phonpe-login.com", 70, "PhonePe"),
        ("india-post-delivery.top", 80, "India Post"),
        ("income-tax-refund.xyz", 80, "Income Tax Department"),
        ("hdfc-bank.com", 45, "HDFC Bank"),
        ("phone-pe-kyc.com", 65, "PhonePe"),
        ("sbikyc.top", 80, "SBI"),
        ("loginsbi.com", 65, "SBI"),
        ("sbikycupdate.com", 70, "SBI"),
        ("hdfcbank-kyc.example.com", 75, "HDFC Bank"),
        ("sbi.login.example.com", 75, "SBI"),
        ("incometax-refund.xyz", 80, "Income Tax Department"),
        ("incomtax-refund.com", 70, "Income Tax Department"),
        ("efiling-refund.com", 65, "Income Tax Department"),
        ("mypaytmcash.top", 50, "Paytm"),
        ("mypaytm.com", 35, "Paytm"),
    ],
)
def test_suspicious(raw, value, brand):
    s = scorer.score(parse_name(raw))
    assert (s.value, s.brand) == (value, brand)
    assert s.reasons


@pytest.mark.parametrize(
    "raw",
    [
        "retail.onlinesbi.sbi",
        "hdfcbank.com",
        "netbanking.hdfcbank.com",
        "netbanking.hdfc.bank.in",
        "eportal.incometax.gov.in",
        "sbi.com",
        "idfcbank.com",
        "netbanking.idfcbank.com",
        "hsbcbank.com",
        "login.hdbank.com.vn",
        "indiahost.com",
        "sbiology.com",
        "income-tax.com",
        # False alarms found on live data
        "geekscream-onlinesho.chatgpt.site",
        "onlinesoa.shop",
        "cdn.online3i.com",
        "checkout.payt.site",
        "paym-page.online",
        "xn--incapost-3rb35ra.ph",
        "payam.com",
        "incometaxadvisers.in",
        "secure-login-portal.com",
        "mail.example.com",
        "x.cluster-local.microsoft-falcon.net",
        "apply.florencecrittenton.org",
        # False alarms found in the 24-hour run
        "ca-secure-filing.com",
        "christian-eiling.chatgpt.site",
        "feiling-fish.chatgpt.site",
        "1ncomemax.top",
        "incomelix.shop",
        "incometraq.shop",
        "incometrax.shop",
        "citibank.example.shop",
        "support.dcbank.org.uk",
        "ww38.indiasport.club",
        "payam-riviera.chatgpt.site",
        "paytr-payment-test.example.dev",
        "menangdicici.live",
        "tybot-bicici.example.com",
        "phonepe.com.mcas.ms",
        "phonepe.com.admin-mcas-df.ms",
    ],
)
def test_not_flagged(raw):
    assert scorer.score(parse_name(raw)).value == 0


@pytest.mark.parametrize(
    "raw",
    [
        "happaytms.example.com",
        "ipphonepertagas.example.asia",
        "xmyirctcrkkgltmucyw.example.eu",
        "wwwicicidirect.com",
        "productpaytmbank.ph",
    ],
)
def test_short_brand_in_the_middle_of_a_word_is_kept_but_not_investigated(raw):
    assert scorer.score(parse_name(raw)).value == 35


def test_international_lookalike():
    raw = "p\u0430ytm.com".encode("idna").decode()
    assert scorer.score(parse_name(raw)).value == 60


def test_fake_official_suffix_is_flagged():
    assert scorer.score(parse_name("hdfcbank.com.verify-kyc.top")).value >= 70


def test_reason_shows_what_was_found():
    reasons = scorer.score(parse_name("paytrn-login.com")).reasons
    assert 'Looks like "paytm" (found "paytrn")' in reasons


def test_speed():
    names = [parse_name(f"host{i}.example{i}.com") for i in range(20_000)]
    start = time.perf_counter()
    for n in names:
        scorer.score(n)
    assert time.perf_counter() - start < 5
