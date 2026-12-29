"""When and through whom a domain was registered. Details about its owner are never kept."""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import yaml

from tracker.domains import DomainName, shared_platform
from tracker.fetch import Fetcher, FetchFailed

FOUND, NOT_FOUND = 200, 404
MAX_NAMESERVERS = 20


@dataclass(frozen=True)
class Registration:
    status: str
    reason: str | None = None
    registered_at: datetime | None = None
    expires_at: datetime | None = None
    registrar: str | None = None
    nameservers: tuple[str, ...] = ()

    def as_data(self) -> dict:
        return {
            "reason": self.reason,
            "registered_at": self.registered_at and self.registered_at.isoformat(),
            "expires_at": self.expires_at and self.expires_at.isoformat(),
            "registrar": self.registrar,
            "nameservers": list(self.nameservers),
        }


def load_registries(path: Path) -> dict[str, str]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _event(data: dict, action: str) -> datetime | None:
    for event in data.get("events", []):
        if event.get("eventAction") == action:
            when = datetime.fromisoformat(event["eventDate"])
            return when if when.tzinfo else when.replace(tzinfo=UTC)
    return None


def _registrar(data: dict) -> str | None:
    """Only the registrar's company name is read. Every other contact is ignored."""
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for field in entity.get("vcardArray", ["vcard", []])[1]:
                if field[0] == "fn":
                    return str(field[3])
    return None


def look_up(fetcher: Fetcher, name: DomainName, registries: dict[str, str]) -> Registration:
    platform = shared_platform(name)
    if platform:
        return Registration("unavailable", f"Hosted on a shared platform ({platform})")
    ending = name.suffix.rsplit(".", 1)[-1]
    if ending not in registries:
        return Registration("unavailable", f"The .{ending} registry offers no public lookup")
    reply = fetcher.send(
        "GET",
        f"{registries[ending]}domain/{name.registered}",
        headers={"Accept": "application/rdap+json"},
        accept=(FOUND, NOT_FOUND),
    )
    if reply.status == NOT_FOUND:
        return Registration("none", "The registry has no record of this name")
    data = reply.json()
    try:
        servers = [n["ldhName"].rstrip(".").lower() for n in data.get("nameservers", [])]
        return Registration(
            "done",
            registered_at=_event(data, "registration"),
            expires_at=_event(data, "expiration"),
            registrar=_registrar(data),
            nameservers=tuple(sorted(servers))[:MAX_NAMESERVERS],
        )
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise FetchFailed(f"{reply.host}: unexpected reply") from None
