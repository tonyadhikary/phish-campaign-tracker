"""Decide whether each source is delivering data."""

from dataclasses import dataclass
from datetime import datetime, timedelta

QUIET_AFTER = timedelta(minutes=5)
BEHIND_SECONDS = 600


@dataclass(frozen=True)
class FamilyHealth:
    family: str
    status: str
    last_entry_at: datetime | None
    behind_seconds: int | None


def assess(rows: dict, now: datetime) -> list[FamilyHealth]:
    """Judge each family by its freshest log, since older logs go silent as they expire."""
    state = rows["state"]["state"]
    families: dict[str, list[dict]] = {}
    for position in rows["positions"]:
        families.setdefault(position["family"], []).append(position)

    result = []
    for family, positions in sorted(families.items()):
        last_saved = max(p["updated_at"] for p in positions)
        last_entry = max(
            (p["last_entry_at"] for p in positions if p["last_entry_at"]), default=None
        )
        behind = int((now - last_entry).total_seconds()) if last_entry else None
        if state == "stopped":
            status = "stopped"
        elif state == "paused_storage":
            status = "paused"
        elif now - last_saved > QUIET_AFTER:
            status = "quiet"
        elif behind is not None and behind > BEHIND_SECONDS:
            status = "catching_up"
        else:
            status = "ok"
        result.append(FamilyHealth(family, status, last_entry, behind))
    return result
