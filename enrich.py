#!/usr/bin/env python3
"""enrich.py — attach CVE/exploit references to results.json via searchsploit.

usage:
    python3 enrich.py --results run/results.json
    python3 enrich.py --results run/results.json --out enriched.json
"""
import argparse
import json
import re
import shutil
import subprocess

import contract

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
CRITICAL_WORDS = ("remote code execution", "rce", "command injection",
                  "buffer overflow", "use-after-free", "stack overflow")
HIGH_WORDS = ("sql injection", "injection", "deserialization",
              "path traversal", "auth bypass", "authentication bypass")
MEDIUM_WORDS = ("xss", "cross-site", "open redirect",
                "information disclosure", "csrf")


def severity_for(title):
    text = (title or "").lower()
    if any(w in text for w in CRITICAL_WORDS):
        return "critical"
    if any(w in text for w in HIGH_WORDS):
        return "high"
    if any(w in text for w in MEDIUM_WORDS):
        return "medium"
    return "low"


def parse_searchsploit_json(text, host="", port=None):
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    results = data.get("RESULTS_EXPLOIT") or []
    out, seen = [], set()
    for item in results:
        title = item.get("Title", "") or ""
        for cve in CVE_RE.findall(title):
            cve = cve.upper()
            if cve in seen:
                continue
            seen.add(cve)
            edb = item.get("EDB-ID", "")
            out.append(contract.make_cve_finding(
                cve, severity_for(title), host, port,
                description=title, source="searchsploit",
                references=[f"https://www.exploit-db.com/exploits/{edb}"]
                if edb else None))
    return out


def search(product, version, host, port, tool):
    cmd = [tool, "--json", product]
    if version:
        cmd.append(version)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return []
    return parse_searchsploit_json(proc.stdout, host, port)


def enrich(results, tool=None):
    tool = tool or shutil.which("searchsploit")
    if not tool:
        return {"added": 0, "note": "searchsploit не установлен"}
    added = 0
    for host in results.get("hosts", []):
        cves = host.get("cves", []) or []
        seen = {(c.get("id"), str(c.get("port"))) for c in cves}
        for port in host.get("ports", []):
            product = (port.get("product") or "").strip()
            version = (port.get("version") or "").strip()
            if not product:
                continue
            for finding in search(product, version, host.get("ip"),
                                  port.get("port"), tool):
                key = (finding["id"], str(finding.get("port")))
                if key in seen:
                    continue
                seen.add(key)
                cves.append(finding)
                added += 1
        host["cves"] = cves
    return {"added": added}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()

    with open(args.results, encoding="utf-8") as f:
        data = json.load(f)
    status = enrich(data)
    out = args.out or args.results
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(json.dumps({"status": status, "out": out}, ensure_ascii=False))


if __name__ == "__main__":
    main()
