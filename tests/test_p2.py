import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import mitm  # noqa: E402
import orchestrator  # noqa: E402
import scope  # noqa: E402
import service_actions  # noqa: E402


def test_applicable_services():
    host = {"ip": "192.168.31.1", "ports": [
        {"port": "445", "proto": "tcp", "name": "microsoft-ds"},
        {"port": "389", "proto": "tcp", "name": "ldap"},
        {"port": "3389", "proto": "tcp", "name": "ms-wbt-server"},
        {"port": "443", "proto": "tcp", "name": "https"},
    ]}
    actions = service_actions.applicable(host)
    for action in ("smb", "ldap", "rdp", "tls"):
        assert action in actions


def test_build_new_actions():
    cmd, err = service_actions.build("rdp", "1.2.3.4", 3389)
    assert err is None and "rdp-enum-encryption" in " ".join(cmd)

    cmd, err = service_actions.build("ldap", "1.2.3.4", 389)
    if service_actions.which_any(service_actions.TOOLS["ldapsearch"]):
        assert err is None and "ldap://1.2.3.4" in " ".join(cmd)
    else:
        assert "не установлен" in err

    cmd, err = service_actions.build("snmp", "1.2.3.4")
    if service_actions.which_any(service_actions.TOOLS["snmpwalk"]):
        assert err is None
    else:
        assert "не установлен" in err

    cmd, err = service_actions.build("tls", "1.2.3.4", 443)
    assert err is None or "не установлены" in err


def test_orchestrator_new_steps():
    hosts = [{"ip": "192.168.31.9", "ports": [
        {"port": "389", "proto": "tcp", "name": "ldap"},
        {"port": "3389", "proto": "tcp", "name": "ms-wbt-server"},
        {"port": "443", "proto": "tcp", "name": "https"},
    ]}]
    steps = orchestrator.build_steps(hosts)
    actions = {step["action"] for step in steps}
    assert {"ldap", "rdp", "tls"} <= actions


def test_mitm_builders():
    cmd = " ".join(mitm.bettercap_arp("wlan1", "192.168.31.9",
                                      "192.168.31.1", 30))
    assert "arp.spoof on" in cmd
    assert "192.168.31.9" in cmd

    cmd = " ".join(mitm.bettercap_dns("wlan1", "example.lan",
                                      "192.168.31.192", 30))
    assert "dns.spoof on" in cmd
    assert "example.lan" in cmd


def test_mitm_scope_denies(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["192.168.31.0/24"],
                                      "domains": []}))
    monkeypatch.setattr(scope, "AUDIT", str(tmp_path / "audit.log"))
    ok, reason = mitm.scope_check(["8.8.8.8"], str(scope_file))
    assert not ok and "вне scope" in reason
