import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).parent.parent.parent
PROXY = ROOT / "docker" / "proxy"
SERVICES = {
    "cloudflare-dns.com",
    "urlscan.io",
    "discord.com",
    "safebrowsing.googleapis.com",
    "raw.githubusercontent.com",
}


def approved(name):
    text = (PROXY / name).read_text()
    return set(re.findall(r"^acl approved dstdomain -n (\S+)$", text, re.MULTILINE))


def rules(name):
    lines = (PROXY / name).read_text().splitlines()
    return [x for x in lines if x and not x.startswith(("#", "acl approved"))]


def test_investigator_may_reach_only_its_services_and_registries():
    addresses = yaml.safe_load((ROOT / "config" / "registries.yaml").read_text()).values()
    assert all(a.startswith("https://") and a.endswith("/") for a in addresses)
    assert approved("investigator.conf") == SERVICES | {urlsplit(a).hostname for a in addresses}


def test_collector_proxy_is_unchanged():
    assert approved("squid.conf") == {
        "www.gstatic.com",
        "mon.sycamore.ct.letsencrypt.org",
        ".mon.ct.ipng.ch",
    }


def test_both_proxies_have_the_same_rules():
    assert rules("investigator.conf") == rules("squid.conf")
