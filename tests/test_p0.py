import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import chain  # noqa: E402
import contract  # noqa: E402
import findings_db  # noqa: E402
import orchestrator  # noqa: E402
import scope  # noqa: E402


def test_scope_allow_deny(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["192.168.31.0/24"],
                                      "domains": []}))
    audit = tmp_path / "audit.log"
    monkeypatch.setattr(scope, "AUDIT", str(audit))

    ok, _ = scope.require("192.168.31.5", "test", str(scope_file))
    assert ok
    ok, reason = scope.require("8.8.8.8", "test", str(scope_file))
    assert not ok and "вне scope" in reason
    assert audit.exists()


def test_findings_diff(tmp_path):
    db = str(tmp_path / "findings.db")
    run1 = {"hosts": [{"ip": "10.0.0.1",
                       "ports": [{"port": "80", "proto": "tcp"}]}]}
    run2 = {"hosts": [
        {"ip": "10.0.0.1", "ports": [{"port": "80", "proto": "tcp"},
                                     {"port": "8080", "proto": "tcp"}]},
        {"ip": "10.0.0.2", "ports": [{"port": "22", "proto": "tcp"}]},
    ]}
    findings_db.run_diff_and_record(db, run1)
    delta = findings_db.run_diff_and_record(db, run2)

    assert "10.0.0.2" in delta["added_hosts"]
    assert "10.0.0.1:8080/tcp" in delta["added_ports"]
    assert delta["removed_hosts"] == []


def test_contract_cve():
    finding = contract.make_cve_finding("CVE-2024-1234", "high",
                                        "1.2.3.4", 80)
    contract.validate_findings({"cves": [finding]})

    line = ('{"host":"1.2.3.4","port":80,"info":{"name":"x",'
            '"severity":"high","classification":'
            '{"cve-id":["CVE-2024-1234"]}}}')
    parsed = contract.parse_nuclei_jsonl(line)
    assert parsed[0]["id"] == "CVE-2024-1234"

    with pytest.raises(ValueError):
        contract.validate_findings(
            {"cves": [{"id": "bad", "severity": "high"}]})


def test_chain_validation():
    assert chain.validate(["web", "nuclei"]) == []
    assert chain.validate(["nuclei"])  # requires web


def test_orchestrator_scope_gate(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["10.0.0.0/8"],
                                      "domains": []}))
    audit = tmp_path / "audit.log"
    monkeypatch.setattr(scope, "AUDIT", str(audit))

    hosts = [{"ip": "192.168.31.1",
              "ports": [{"port": "80", "proto": "tcp", "name": "http"}]}]
    orch = orchestrator.Orchestrator(
        hosts, outdir=str(tmp_path / "out"), dry=True,
        scope_path=str(scope_file))
    reasons = [orch.gate(step) for step in orch.steps]
    assert any(r and "вне scope" in r for r in reasons)


def test_nuclei_findings():
    line = ('{"host":"1.2.3.4","port":80,"info":{"name":"x",'
            '"severity":"high","classification":'
            '{"cve-id":["CVE-2024-1234"]}}}')
    result = orchestrator.action_findings("nuclei", line, "1.2.3.4", 80)
    assert result["cves"][0]["id"] == "CVE-2024-1234"
    assert result["cves"][0]["severity"] == "high"
