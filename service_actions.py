#!/usr/bin/env python3
"""service_actions.py — explicit per-service actions (linear, one command).

ONLY for authorized targets / your own devices.

usage:
    python3 service_actions.py --check
    python3 service_actions.py --action web    --host 192.168.31.1 --port 3000
    python3 service_actions.py --action nuclei --host 192.168.31.1 --port 3000
    python3 service_actions.py --action smb    --host 192.168.31.50
    python3 service_actions.py --action ssh    --host 192.168.31.50 --port 22
    python3 service_actions.py --action dns    --host example.com
"""
import argparse
import json
import shutil
import subprocess
import sys

TOOLS = {
    "httpx": ["httpx", "httpx-toolkit"],
    "nuclei": ["nuclei"],
    "enum4linux": ["enum4linux-ng", "enum4linux"],
    "ssh-audit": ["ssh-audit"],
    "dig": ["dig"],
    "nmap": ["nmap"],
    "ldapsearch": ["ldapsearch"],
    "snmpwalk": ["snmpwalk"],
    "sslscan": ["sslscan"],
    "testssl": ["testssl", "testssl.sh"],
}

CATALOG = {
    "web": {"label": "Web (httpx)", "needs": {80, 443, 3000, 3001,
                                             8008, 8080, 8443},
            "names": {"http", "https"}},
    "nuclei": {"label": "CVE (nuclei)", "needs": {80, 443, 3000, 3001,
                                                  8008, 8080, 8443},
               "names": {"http", "https"}},
    "smb": {"label": "SMB (enum4linux)", "needs": {445, 139},
            "names": {"smb", "microsoft-ds", "netbios-ssn"}},
    "ssh": {"label": "SSH (ssh-audit)", "needs": {22}, "names": {"ssh"}},
    "ldap": {"label": "LDAP (ldapsearch)", "needs": {389, 636},
             "names": {"ldap", "ldaps"}},
    "rdp": {"label": "RDP (nmap NSE)", "needs": {3389},
            "names": {"ms-wbt-server"}},
    "snmp": {"label": "SNMP (snmpwalk)", "needs": {161}, "names": {"snmp"}},
    "tls": {"label": "TLS (sslscan/testssl)", "needs": {443, 8443},
            "names": {"https", "ssl"}},
}


def applicable(host):
    """Return catalog action ids that make sense for a scanned host."""
    ports = {str(p.get("port")) for p in host.get("ports", [])}
    names = {p.get("name", "") for p in host.get("ports", [])}
    out = []
    for action, meta in CATALOG.items():
        if ports & {str(p) for p in meta["needs"]} or names & meta["names"]:
            out.append(action)
    return out


def which_any(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def check():
    return {label: which_any(names) for label, names in TOOLS.items()}


def build(action, host, port=None, scheme="http"):
    if action == "web":
        tool = which_any(TOOLS["httpx"])
        if not tool:
            return None, "httpx не установлен"
        url = f"{scheme}://{host}" + (f":{port}" if port else "")
        return [tool, "-u", url, "-silent", "-title", "-tech-detect",
                "-status-code"], None
    if action == "nuclei":
        tool = which_any(TOOLS["nuclei"])
        if not tool:
            return None, "nuclei не установлен"
        url = f"{scheme}://{host}" + (f":{port}" if port else "")
        return [tool, "-u", url, "-severity",
                "low,medium,high,critical", "-jsonl", "-silent"], None
    if action == "smb":
        tool = which_any(TOOLS["enum4linux"])
        if not tool:
            return None, "enum4linux(-ng) не установлен"
        return [tool, "-A", host], None
    if action == "ssh":
        tool = which_any(TOOLS["ssh-audit"])
        if not tool:
            return None, "ssh-audit не установлен"
        return [tool, f"{host}:{port or 22}"], None
    if action == "dns":
        tool = which_any(TOOLS["dig"])
        if not tool:
            return None, "dig не установлен"
        return [tool, "+short", "any", host], None
    if action == "ldap":
        tool = which_any(TOOLS["ldapsearch"])
        if not tool:
            return None, "ldapsearch не установлен"
        return [tool, "-x", "-H", f"ldap://{host}", "-s", "base"], None
    if action == "rdp":
        tool = which_any(TOOLS["nmap"])
        if not tool:
            return None, "nmap не установлен"
        return [tool, "-Pn", "-p", str(port or 3389), "--script",
                "rdp-enum-encryption,rdp-ntlm-info", host], None
    if action == "snmp":
        tool = which_any(TOOLS["snmpwalk"])
        if not tool:
            return None, "snmpwalk не установлен"
        return [tool, "-v2c", "-c", "public", host], None
    if action == "tls":
        tool = which_any(TOOLS["sslscan"])
        if tool:
            return [tool, f"{host}:{port or 443}"], None
        tool = which_any(TOOLS["testssl"])
        if tool:
            return [tool, f"{host}:{port or 443}"], None
        return None, "sslscan/testssl не установлены"
    return None, f"неизвестное действие: {action}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--action")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--scheme", default="http")
    args = ap.parse_args()

    if args.check:
        print(json.dumps(check(), ensure_ascii=False, indent=2))
        return

    if not args.action or not args.host:
        ap.error("нужны --action и --host")

    cmd, err = build(args.action, args.host, args.port, args.scheme)
    if err:
        print(f"[error] {err}", file=sys.stderr)
        sys.exit(1)

    print("[run] " + " ".join(cmd), file=sys.stderr)
    sys.exit(subprocess.call(cmd))


if __name__ == "__main__":
    main()
