import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import enrich  # noqa: E402
import report  # noqa: E402

DATA = {"hosts": [
    {"ip": "192.168.31.1", "hostname": "XiaoQiang", "vendor": "Xiaomi",
     "label": "роутер",
     "cves": [{"id": "CVE-2024-1234", "severity": "critical",
               "host": "192.168.31.1", "port": 80,
               "description": "RCE in nginx"}],
     "ports": [{"port": "80", "proto": "tcp", "name": "http",
                "product": "nginx", "version": "1.18"}]},
]}


def test_report_markdown():
    md = report.build_markdown(DATA)
    assert "CVE-2024-1234" in md
    assert "CRITICAL" in md
    assert "рекомендация" in md


def test_report_html():
    html = report.build_html(DATA)
    assert "LAN Recon Report" in html
    assert "CVE-2024-1234" in html
    assert "critical" in html.lower()


def test_enrich_parse():
    text = json.dumps({"RESULTS_EXPLOIT": [{
        "Title": "nginx 1.18 - Remote Code Execution (CVE-2024-1234)",
        "EDB-ID": "12345"}]})
    found = enrich.parse_searchsploit_json(text, "1.2.3.4", 80)
    assert found[0]["id"] == "CVE-2024-1234"
    assert found[0]["severity"] == "critical"
    assert found[0]["source"] == "searchsploit"
