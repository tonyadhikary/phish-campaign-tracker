import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent
PASSWORDS = ("POSTGRES_PASSWORD", "COLLECTOR_DB_PASSWORD", "WEB_DB_PASSWORD")


@pytest.fixture(scope="module")
def config():
    result = subprocess.run(
        ["docker", "compose", "-f", str(ROOT / "compose.yaml"), "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=os.environ | dict.fromkeys(PASSWORDS, "x"),
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_every_service_is_locked_down(config):
    assert set(config["services"]) == {"db", "collector", "web", "proxy", "frontdoor"}
    for name, s in config["services"].items():
        assert s["user"].split(":")[0] not in ("", "0", "root"), name
        assert s["read_only"] is True, name
        assert s["cap_drop"] == ["ALL"], name
        assert not s.get("cap_add") and not s.get("privileged"), name
        assert s["security_opt"] == ["no-new-privileges:true"], name
        assert int(s["mem_limit"]) > 0 and float(s["cpus"]) > 0 and s["pids_limit"] > 0, name
        assert s["restart"] == "no", name
        assert s["logging"]["options"] == {"max-size": "10m", "max-file": "1"}, name
        assert all(v["type"] == "volume" for v in s.get("volumes", [])), name


def test_total_memory(config):
    total = sum(int(s["mem_limit"]) for s in config["services"].values())
    assert total <= 1.5 * 1024**3


def test_only_the_front_door_is_published_and_only_locally(config):
    ports = {
        (name, p["host_ip"], p["published"])
        for name, s in config["services"].items()
        for p in s.get("ports", [])
    }
    assert ports == {("frontdoor", "127.0.0.1", "8080")}


def test_networks(config):
    networks = {name: set(s["networks"]) for name, s in config["services"].items()}
    assert networks == {
        "db": {"data", "page_data"},
        "collector": {"data", "outbound"},
        "web": {"page_data", "page"},
        "proxy": {"outbound", "internet"},
        "frontdoor": {"page", "edge"},
    }
    for name in ("data", "page_data", "outbound", "page"):
        assert config["networks"][name]["internal"] is True


def test_each_service_only_gets_its_own_password(config):
    environments = {n: json.dumps(s.get("environment", {})) for n, s in config["services"].items()}
    assert "tracker_web" not in environments["collector"]
    assert "tracker_collector" not in environments["web"]
    assert environments["proxy"] == environments["frontdoor"] == "{}"
