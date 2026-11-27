import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import webatk  # noqa: E402


def test_fuzz_ffuf():
    argv = webatk.fuzz_argv("http://x/", "/w")
    assert argv[0] == "ffuf"
    assert "http://x/FUZZ" in argv
    assert "-rate" in argv


def test_fuzz_gobuster():
    argv = webatk.fuzz_argv("http://x/", "/w", tool="gobuster")
    assert argv[0] == "gobuster"
    assert "-x" in argv
    assert "--delay" in argv


def test_nuclei_argv():
    argv = webatk.nuclei_argv("http://x", severity="high,critical", rate=10)
    assert "-rate-limit" in argv and "10" in argv
    assert "high,critical" in argv


def test_recon_argv():
    cmds = webatk.recon_argv("example.ru", ("subfinder",))
    labels = [c[0] for c in cmds]
    assert "subfinder" in labels
    assert "httpx" in labels


def test_iocs_shape():
    res = webatk.iocs_from_pcap("/nonexistent.pcap")
    assert isinstance(res, dict)
    assert "urls" in res


def test_check_tools():
    tools = webatk.check()
    assert "nuclei" in tools
