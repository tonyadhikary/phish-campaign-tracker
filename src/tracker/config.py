"""Settings, brands and scoring weights."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Brand:
    name: str
    aliases: tuple[str, ...]
    official: tuple[str, ...]
    generic_aliases: frozenset[str]
    exact_aliases: frozenset[str]


@dataclass(frozen=True)
class Scoring:
    weights: dict[str, int]
    phishing_words: frozenset[str]
    risky_suffixes: frozenset[str]
    safe_suffixes: tuple[str, ...]
    not_lookalikes: frozenset[str]
    investigate_at: int
    alert_at: int


@dataclass(frozen=True)
class Settings:
    database_url: str
    proxy_url: str | None
    log_families: tuple[str, ...]
    db_warn_bytes: int
    db_pause_bytes: int


MODES = ("off", "lookups", "full")
WEBHOOK_START = "https://discord.com/api/webhooks/"


@dataclass(frozen=True)
class InvestigatorSettings:
    database_url: str
    proxy_url: str | None
    mode: str
    # Left out of the printed form, so they cannot reach a log by accident.
    urlscan_key: str | None = field(repr=False)
    safe_browsing_key: str | None = field(repr=False)
    webhook_url: str | None = field(repr=False)


def load_brands(path: Path) -> tuple[Brand, ...]:
    rows = yaml.safe_load(path.read_text(encoding="utf-8"))
    return tuple(
        Brand(
            name=row["name"],
            aliases=tuple(row["aliases"]),
            official=tuple(row["official"]),
            generic_aliases=frozenset(row.get("generic", ())),
            exact_aliases=frozenset(row.get("exact", ())),
        )
        for row in rows
    )


def load_scoring(path: Path) -> Scoring:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Scoring(
        weights=data["weights"],
        phishing_words=frozenset(data["phishing_words"]),
        risky_suffixes=frozenset(data["risky_suffixes"]),
        safe_suffixes=tuple(data["safe_suffixes"]),
        not_lookalikes=frozenset(data["not_lookalikes"]),
        investigate_at=data["investigate_at"],
        alert_at=data["alert_at"],
    )


def settings_from_env(env: Mapping[str, str]) -> Settings:
    if not env.get("DATABASE_URL"):
        raise ValueError("DATABASE_URL is not set")
    families = env.get("LOG_FAMILIES") or "Sycamore,Gouda"
    return Settings(
        database_url=env["DATABASE_URL"],
        proxy_url=env.get("PROXY_URL") or None,
        log_families=tuple(f.strip() for f in families.split(",") if f.strip()),
        db_warn_bytes=int(env.get("DB_WARN_BYTES") or 400_000_000),
        db_pause_bytes=int(env.get("DB_PAUSE_BYTES") or 500_000_000),
    )


def investigator_settings(env: Mapping[str, str]) -> InvestigatorSettings:
    if not env.get("DATABASE_URL"):
        raise ValueError("DATABASE_URL is not set")
    mode = env.get("INVESTIGATE", "").strip().lower() or "off"
    if mode not in MODES:
        raise ValueError(f"INVESTIGATE must be one of: {', '.join(MODES)}")

    def key(name: str) -> str | None:
        value = env.get(name, "").strip()
        if not value.isascii() or not value.isprintable():
            raise ValueError(f"{name} holds characters that a key cannot have")
        return value or None

    webhook = key("DISCORD_WEBHOOK_URL")
    if webhook and not webhook.startswith(WEBHOOK_START):
        raise ValueError(f"DISCORD_WEBHOOK_URL must start with {WEBHOOK_START}")
    return InvestigatorSettings(
        database_url=env["DATABASE_URL"],
        proxy_url=env.get("PROXY_URL") or None,
        mode=mode,
        urlscan_key=key("URLSCAN_API_KEY"),
        safe_browsing_key=key("SAFE_BROWSING_API_KEY"),
        webhook_url=webhook,
    )
