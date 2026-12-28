from pathlib import Path

import pytest

from tracker.config import load_brands, load_scoring, settings_from_env

CONFIG = Path(__file__).parent.parent / "config"
BRANDS = CONFIG / "brands.yaml"
SCORING = CONFIG / "scoring.yaml"


def test_loads_eight_brands():
    assert {b.name for b in load_brands(BRANDS)} == {
        "SBI",
        "HDFC Bank",
        "ICICI Bank",
        "Paytm",
        "PhonePe",
        "IRCTC",
        "India Post",
        "Income Tax Department",
    }


def test_thresholds():
    s = load_scoring(SCORING)
    assert (s.investigate_at, s.alert_at) == (40, 70)


def test_settings_defaults():
    s = settings_from_env({"DATABASE_URL": "postgresql://x"})
    assert s.log_families == ("Sycamore", "Gouda")
    assert (s.db_warn_bytes, s.db_pause_bytes) == (400_000_000, 500_000_000)


def test_log_families_can_be_reduced_to_one():
    s = settings_from_env({"DATABASE_URL": "postgresql://x", "LOG_FAMILIES": " Gouda ,"})
    assert s.log_families == ("Gouda",)


def test_missing_database_url_is_named():
    with pytest.raises(ValueError, match="DATABASE_URL"):
        settings_from_env({})
