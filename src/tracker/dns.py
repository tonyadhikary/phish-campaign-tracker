"""Addresses, nameservers and network owners, asked through Cloudflare's encrypted DNS service."""

import ipaddress
import random
import string
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlencode

from tracker.domains import DomainName, shared_platform
from tracker.fetch import Fetcher, FetchFailed, RateLimited

SERVICE = "https://cloudflare-dns.com/dns-query"
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "TXT": 16, "AAAA": 28}
OK, NO_SUCH_NAME = 0, 3
MAX_ADDRESSES = 20
MAX_OWNER_LOOKUPS = 4
REMEMBER_MADE_UP = 86_400


@dataclass(frozen=True)
class Network:
    asn: int
    owner: str
    prefix: str
    country: str


@dataclass(frozen=True)
class DnsResult:
    status: str
    addresses: tuple[str, ...]
    cname: str | None
    nameservers: tuple[str, ...]
    networks: tuple[Network, ...]
    wildcard: bool  # the registry gives this address to names nobody owns


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _host(text: str) -> str:
    return text.rstrip(".").lower()


class Resolver:
    def __init__(self, fetcher: Fetcher, monotonic: Callable[[], float] = time.monotonic):
        self._fetcher = fetcher
        self._monotonic = monotonic
        self._made_up: dict[str, tuple[float, frozenset[str]]] = {}
        self._owners: dict[int, str] = {}

    def _ask(self, name: str, kind: str) -> dict[int, list[str]]:
        """Return the answers by record type."""
        query = urlencode({"name": name, "type": kind})
        reply = self._fetcher.send(
            "GET", f"{SERVICE}?{query}", headers={"Accept": "application/dns-json"}
        ).json()
        try:
            if reply["Status"] not in (OK, NO_SUCH_NAME):
                raise FetchFailed("The domain's own servers did not answer")
            found: dict[int, list[str]] = {}
            for answer in reply.get("Answer", []):
                found.setdefault(answer["type"], []).append(str(answer["data"]))
            return found
        except (KeyError, TypeError, AttributeError):
            raise FetchFailed("cloudflare-dns.com: unexpected reply") from None

    def look_up(self, name: DomainName) -> DnsResult:
        first = self._ask(name.full, "A")
        found = first.get(TYPES["A"], []) + self._ask(name.full, "AAAA").get(TYPES["AAAA"], [])
        addresses = tuple(str(a) for a in map(_address, found) if a)[:MAX_ADDRESSES]
        nameservers = self._ask(name.registered, "NS").get(TYPES["NS"], [])
        cname = first.get(TYPES["CNAME"], [None])[0]
        wildcard = bool(addresses) and not nameservers and self._is_wildcard(name, addresses)
        return DnsResult(
            status="done" if addresses else "none",
            addresses=addresses,
            cname=_host(cname) if cname else None,
            nameservers=tuple(sorted(map(_host, nameservers)))[:MAX_ADDRESSES],
            networks=self._networks(addresses),
            wildcard=wildcard,
        )

    def _is_wildcard(self, name: DomainName, addresses: tuple[str, ...]) -> bool:
        """Compare with a made-up name under the same ending."""
        if shared_platform(name):
            return False
        now = self._monotonic()
        known = self._made_up.get(name.suffix)
        if known is None or now - known[0] > REMEMBER_MADE_UP:
            word = "".join(random.choices(string.ascii_lowercase, k=16))  # noqa: S311
            found = self._ask(f"{word}.{name.suffix}", "A").get(TYPES["A"], [])
            known = (now, frozenset(found))
            self._made_up[name.suffix] = known
        return bool(known[1].intersection(addresses))

    def _networks(self, addresses: tuple[str, ...]) -> tuple[Network, ...]:
        networks: dict[str, Network] = {}
        public = [a for a in map(ipaddress.ip_address, addresses) if a.is_global]
        for address in public[:MAX_OWNER_LOOKUPS]:
            try:
                network = self._network(address)
            except RateLimited:
                raise
            except FetchFailed:
                continue  # the address is still worth keeping
            if network:
                networks[network.prefix] = network
        return tuple(networks.values())

    def _text(self, name: str) -> list[str] | None:
        """Team Cymru answers with one line of values separated by "|"."""
        lines = self._ask(name, "TXT").get(TYPES["TXT"])
        return [part.strip() for part in lines[0].replace('"', "").split("|")] if lines else None

    def _network(self, address) -> Network | None:
        zone = "origin" if address.version == 4 else "origin6"
        reverse = address.reverse_pointer.removesuffix(".in-addr.arpa").removesuffix(".ip6.arpa")
        origin = self._text(f"{reverse}.{zone}.asn.cymru.com")
        if not origin:
            return None
        try:
            asn, prefix, country = int(origin[0].split()[0]), origin[1], origin[2]
        except (IndexError, ValueError):
            raise FetchFailed("Team Cymru: unexpected reply") from None
        if asn not in self._owners:
            owner = self._text(f"AS{asn}.asn.cymru.com")
            if len(self._owners) >= 5000:
                self._owners.clear()
            self._owners[asn] = owner[-1] if owner else ""
        return Network(asn, self._owners[asn], prefix, country)
