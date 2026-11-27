#!/usr/bin/env python3
"""chain.py — ready task templates and buildable chains.

A chain is an ordered list of task ids, e.g. ["portscan","web","nuclei","smb"].
`discover`/`portscan` are input stages; the rest map to orchestrated actions.

usage:
    python3 chain.py --list
    python3 chain.py --check web,nuclei
"""
import argparse
import json
import sys

TASKS = {
    "discover": {"label": "Обнаружение (ARP/ICMP)", "tool": None,
                 "phase": "discovery", "requires": None},
    "portscan": {"label": "Скан портов (nmap/netscan)", "tool": "nmap",
                 "phase": "scan", "requires": None},
    "web": {"label": "Web-проба (httpx)", "tool": "httpx",
            "phase": "web", "requires": None},
    "nuclei": {"label": "CVE (nuclei)", "tool": "nuclei",
               "phase": "vuln", "requires": "web"},
    "smb": {"label": "SMB (enum4linux)", "tool": "enum4linux",
            "phase": "smb", "requires": None},
    "ssh": {"label": "SSH (ssh-audit)", "tool": "ssh-audit",
            "phase": "ssh", "requires": None},
    "ldap": {"label": "LDAP (ldapsearch)", "tool": "ldapsearch",
             "phase": "ldap", "requires": None},
    "rdp": {"label": "RDP (nmap NSE)", "tool": "nmap",
            "phase": "rdp", "requires": None},
    "snmp": {"label": "SNMP (snmpwalk)", "tool": "snmpwalk",
             "phase": "snmp", "requires": None},
    "tls": {"label": "TLS (sslscan)", "tool": "sslscan",
            "phase": "tls", "requires": None},
    "dns": {"label": "DNS (dig)", "tool": "dig",
            "phase": "dns", "requires": None},
    "sniff": {"label": "Сниффинг (tcpdump)", "tool": "tcpdump",
              "phase": "sniff", "requires": None},
    "mitm": {"label": "MITM (ARP/scapy)", "tool": "scapy",
             "phase": "mitm", "requires": None},
}

ORDER = ["discover", "portscan", "web", "nuclei", "smb", "ssh",
         "ldap", "rdp", "snmp", "tls", "dns", "sniff", "mitm"]


def default_chain():
    return ["portscan", "web", "nuclei", "smb", "ssh"]


def parse_csv(text):
    return [x.strip() for x in text.split(",") if x.strip()]


def validate(chain):
    errors = []
    seen = set()
    for name in chain:
        if name not in TASKS:
            errors.append(f"неизвестная задача: {name}")
            continue
        req = TASKS[name]["requires"]
        if req and req not in seen:
            errors.append(f"'{name}' требует '{req}' раньше в цепочке")
        seen.add(name)
    return errors


def describe(chain):
    return [{"id": name, "label": TASKS[name]["label"],
             "tool": TASKS[name]["tool"], "requires": TASKS[name]["requires"]}
            for name in chain if name in TASKS]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--check")
    args = ap.parse_args()
    if args.check:
        chain = parse_csv(args.check)
        print(json.dumps({"chain": describe(chain),
                          "errors": validate(chain)},
                         ensure_ascii=False, indent=2))
        sys.exit(1 if validate(chain) else 0)
    print(json.dumps({"tasks": [{"id": k, **v} for k, v in TASKS.items()],
                      "default": default_chain()},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
