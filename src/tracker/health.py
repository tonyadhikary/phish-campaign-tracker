"""Decide whether each source is delivering data."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from tracker.ctlog import TILE

QUIET_AFTER = timedelta(minutes=5)
BEHIND_SECONDS = 600


@dataclass(frozen=True)
class FamilyHealth:
    family: str
    status: str
    last_entry_at: datetime | None
    behind_seconds: int | None


def assess(rows: dict, now: datetime) -> list[FamilyHealth]:
    """A finished log may go silent as it expires, but one with entries waiting may not."""
    state = rows["state"]["state"]
    families: dict[str, list[dict]] = {}
    for position in rows["positions"]:
        families.setdefault(position["family"], []).append(position)

    result = []
    for family, positions in sorted(families.items()):
        waiting = [p for p in positions if p["tree_size"] - p["next_index"] >= TILE]
        last_saved = max(p["updated_at"] for p in positions)
        stuck = any(now - p["updated_at"] > QUIET_AFTER for p in waiting)
        # The log furthest behind sets the delay. With none behind, the freshest one does.
        times = [p["last_entry_at"] for p in waiting if p["last_entry_at"]]
        all_times = [p["last_entry_at"] for p in positions if p["last_entry_at"]]
        last_entry = min(times) if times else max(all_times, default=None)
        behind = int((now - last_entry).total_seconds()) if last_entry else None
        if state == "stopped":
            status = "stopped"
        elif state == "paused_storage":
            status = "paused"
        elif stuck or now - last_saved > QUIET_AFTER:
            status = "quiet"
        elif times and behind > BEHIND_SECONDS:
            status = "catching_up"
        else:
            status = "ok"
        result.append(FamilyHealth(family, status, last_entry, behind))
    return result
