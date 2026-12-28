"""Understand the static certificate log format: log list, checkpoints and names tiles."""

import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

TILE = 256
LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

# Phishing sites mostly use short-lived free certificates, and logs are split by expiry date.
EXPIRY_WINDOW = timedelta(days=100)
# A log already being read is kept this long after it expires, so its last entries are read.
DRAIN_TIME = timedelta(days=7)
READABLE_STATES = {"qualified", "usable", "readonly", "retired"}


class CorruptTile(Exception):
    """A tile was downloaded but its content is not usable."""


@dataclass(frozen=True)
class Shard:
    name: str
    family: str
    base_url: str


@dataclass(frozen=True)
class Entry:
    index: int
    logged_at: datetime
    names: tuple[str, ...]


def select_shards(
    log_list: dict, families: Sequence[str], now: datetime, known: Collection[str] = ()
) -> list[Shard]:
    shards = []
    for operator in log_list["operators"]:
        for log in operator.get("tiled_logs", []):
            family = next((f for f in families if f in log["description"]), None)
            url = log["monitoring_url"]
            if family is None or not url.startswith("https://"):
                continue
            state = log.get("state", {})
            interval = log["temporal_interval"]
            start = datetime.fromisoformat(interval["start_inclusive"])
            end = datetime.fromisoformat(interval["end_exclusive"])
            current = "usable" in state and start <= now + EXPIRY_WINDOW and end > now
            draining = (
                log["description"] in known
                and not READABLE_STATES.isdisjoint(state)
                and end + DRAIN_TIME > now
            )
            if current or draining:
                shards.append(Shard(log["description"], family, url.rstrip("/") + "/"))
    return shards


def parse_checkpoint(body: bytes) -> int:
    lines = body.split(b"\n")
    if len(lines) < 3 or not lines[1].isdigit():
        raise ValueError("checkpoint is not in the expected format")
    return int(lines[1])


def names_tile_url(shard: Shard, tile: int) -> str:
    tile, last = divmod(tile, 1000)
    path = f"{last:03d}"
    while tile:
        tile, part = divmod(tile, 1000)
        path = f"x{part:03d}/{path}"
    return f"{shard.base_url}tile/names/{path}"


def parse_names_tile(body: bytes, tile: int) -> list[Entry]:
    lines = body.splitlines()
    if len(lines) != TILE:
        raise CorruptTile(f"expected {TILE} entries, found {len(lines)}")
    try:
        rows = [json.loads(line) for line in lines]
        return [
            Entry(
                index=tile * TILE + offset,
                logged_at=datetime.fromtimestamp(row["Timestamp"] / 1000, UTC),
                names=tuple(dict.fromkeys(str(n) for n in row.get("DNS") or ())),
            )
            for offset, row in enumerate(rows)
        ]
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
        OSError,
        RecursionError,
    ) as error:
        raise CorruptTile(str(error)) from error
