import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import elevate  # noqa: E402


def test_needs_root():
    for command in ("scan", "wifi", "mitm", "dashboard"):
        assert elevate.command_needs_root(command)
    for command in ("report", "enrich", "config", "scope"):
        assert not elevate.command_needs_root(command)


def test_elevate_argv():
    argv = elevate.elevate_argv(["scan", "--iface", "wlan1"])
    assert argv[0] == "sudo"
    assert argv[1] == "-E"
    assert "scan" in argv
    assert "--iface" in argv


def test_is_root_matches_os():
    assert elevate.is_root() == (os.geteuid() == 0)


def test_cli_version():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "lanrecon"), "--version"],
        capture_output=True, text=True)
    assert proc.returncode == 0
    assert "lanrecon" in proc.stdout
