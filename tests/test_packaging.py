import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import config  # noqa: E402


def test_config_defaults_when_missing():
    data = config.load(os.path.join(ROOT, "nope.json"))
    assert data["iface"]
    assert data["db"] == "findings.db"


def test_config_override_merges_defaults(tmp_path):
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"iface": "wlan9",
                                "cidr": "10.0.0.0/24"}))
    data = config.load(str(path))
    assert data["iface"] == "wlan9"
    assert data["cidr"] == "10.0.0.0/24"
    assert data["scope"] == "scope.json"  # default preserved


def test_cli_help():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "lanrecon"), "--help"],
        capture_output=True, text=True)
    assert proc.returncode == 0
    assert "dashboard" in proc.stdout
    assert "wifi" in proc.stdout


def test_cli_config():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "lanrecon"), "config"],
        capture_output=True, text=True)
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert "iface" in data and "scope" in data
