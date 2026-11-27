import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import attack_map  # noqa: E402


def test_sqli_map():
    items = attack_map.for_finding(
        {"id": "CVE-2020-1", "info": "SQL injection in login"})
    assert any(m["technique"] == "T1190" for m in items)


def test_default_creds():
    items = attack_map.for_finding(
        {"id": "", "name": "default credentials admin/admin"})
    assert any(m["tactic"] == "Initial Access" for m in items)


def test_eternalblue():
    host = {"cves": [{"id": "CVE-2017-0143", "info": "ms17-010"}]}
    items = attack_map.for_host(host)
    assert any(x["technique"] == "T1210" for x in items)
