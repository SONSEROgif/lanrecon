#!/usr/bin/env python3
"""attack_map.py — MITRE ATT&CK mapping for lanrecon findings."""
import json

# keyword -> (tactic, technique_id, technique_name)
MAP = [
    (("sql injection", "sqli", "sqlmap"),
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (("xss", "cross-site"),
     "Initial Access", "T1189", "Drive-by Compromise"),
    (("rce", "remote code", "exec"),
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (("path traversal", "lfi", "file inclusion"),
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (("ssrf",), "Initial Access", "T1190",
     "Exploit Public-Facing Application"),
    (("cve-2021-44228", "log4j", "log4shell"),
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (("cve-2017-0143", "cve-2017-0144", "cve-2017-0145", "eternalblue",
      "ms17-010"),
     "Initial Access", "T1210", "Exploitation of Remote Services"),
    (("default credentials", "default password"),
     "Initial Access", "T1078", "Valid Accounts"),
    (("brute force", "bruteforce", "weak password"),
     "Credential Access", "T1110", "Brute Force"),
    (("credentials", "password", "hash"),
     "Credential Access", "T1003", "OS Credential Dumping"),
    (("snmp",), "Discovery", "T1613", "Remote System Discovery"),
    (("smb", "samba"), "Lateral Movement", "T1021",
     "Remote Services"),
    (("rdp",), "Lateral Movement", "T1021.001", "Remote Desktop Protocol"),
    (("ssh",), "Lateral Movement", "T1021.004", "SSH"),
    (("tls", "ssl", "weak cipher"),
     "Defense Evasion", "T1071", "Application Layer Protocol"),
    (("information disclosure", "exposed", "sensitive"),
     "Discovery", "T1083", "File and Directory Discovery"),
    (("upnp",), "Persistence", "T1133", "External Remote Services"),
    (("dns",), "Command and Control", "T1071.004", "DNS"),
]


def for_finding(finding):
    """Return list of {tactic, technique, name} for a CVE/service finding."""
    text = " ".join(str(v) for v in (
        finding.get("id", ""), finding.get("name", ""),
        finding.get("info", ""), finding.get("summary", ""),
        finding.get("description", ""))).lower()
    out = []
    seen = set()
    for keys, tactic, tech, name in MAP:
        if any(k in text for k in keys):
            key = (tactic, tech)
            if key not in seen:
                seen.add(key)
                out.append({"tactic": tactic, "technique": tech,
                            "name": name})
    return out


def for_host(host):
    """Map all findings of a host; deduped."""
    out = []
    seen = set()
    for cve in host.get("cves", []):
        for item in for_finding(cve):
            key = (item["tactic"], item["technique"])
            if key not in seen:
                seen.add(key)
                out.append(item)
    return out


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        data = json.load(open(sys.argv[1]))
        for host in data.get("hosts", []):
            print(host.get("ip"), json.dumps(for_host(host),
                                             ensure_ascii=False))
