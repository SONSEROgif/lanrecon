#!/usr/bin/env python3
"""contract.py — fixed JSON contract: orchestrator <-> action workers.

Two envelopes:

  REQUEST  (orchestrator -> worker)
  {
    "contract": "lanrecon.action/v1",
    "id": "<uuid>",
    "target": {"ip": "192.168.31.1", "port": 80, "scheme": "http"},
    "action": "web",
    "params": {"timeout": 60, "retries": 1},
    "meta": {"phase": "web"}
  }

  RESPONSE (worker -> orchestrator)
  {
    "contract": "lanrecon.result/v1",
    "id": "<uuid>",
    "action": "web",
    "status": "ok|fail|skip|timeout",
    "duration_ms": 123,
    "findings": {"live": true, "title": "...", "tech": ["nginx"]},
    "error": null
  }

Usage:
    python3 contract.py --schema
    python3 contract.py --validate file.json
"""
import json
import sys
import uuid

REQ = "lanrecon.action/v1"
RES = "lanrecon.result/v1"
SCHEMA = "1"

VALID_ACTIONS = {"discover", "scan", "web", "nuclei", "smb", "ssh", "dns"}
VALID_STATUS = {"ok", "fail", "skip", "timeout"}
VALID_SEVERITY = {"info", "low", "medium", "high", "critical"}

CVE_SCHEMA = {
    "type": "object",
    "properties": {
        "cves": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,}$"},
                    "severity": {"enum": sorted(VALID_SEVERITY)},
                    "cvss": {"type": "number"},
                    "description": {"type": "string"},
                    "references": {"type": "array",
                                   "items": {"type": "string"}},
                    "host": {"type": "string"},
                    "port": {"type": ["integer", "string", "null"]},
                    "source": {"type": "string"},
                },
                "required": ["id", "severity"],
            },
        },
    },
}


def make_cve_finding(cve_id, severity="info", host="", port=None,
                     cvss=None, description="", source="", references=None):
    finding = {
        "id": cve_id,
        "severity": severity,
        "host": host,
        "port": port,
        "description": description,
        "source": source,
        "references": references or [],
    }
    if cvss is not None:
        finding["cvss"] = cvss
    return finding


def validate_findings(findings):
    if not isinstance(findings, dict):
        raise ValueError("findings must be an object")
    cves = findings.get("cves", [])
    if not isinstance(cves, list):
        raise ValueError("findings.cves must be an array")
    import re
    for item in cves:
        if not isinstance(item, dict):
            raise ValueError("cve item must be an object")
        cid = item.get("id")
        if not isinstance(cid, str) or not re.match(r"^CVE-\d{4}-\d{4,}$", cid):
            raise ValueError(f"bad CVE id: {cid!r}")
        if item.get("severity") not in VALID_SEVERITY:
            raise ValueError(f"bad severity: {item.get('severity')!r}")


def parse_nuclei_jsonl(text, default_host="", default_port=None):
    """Convert `nuclei -jsonl` lines into contract CVE findings."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = data.get("info") or {}
        classification = info.get("classification") or {}
        cve = classification.get("cve-id")
        if isinstance(cve, list):
            cve = cve[0] if cve else None
        if not cve:
            continue
        out.append(make_cve_finding(
            cve,
            severity=info.get("severity", "info"),
            host=data.get("host", default_host),
            port=data.get("port", default_port),
            description=info.get("name", ""),
            source="nuclei",
            references=[classification.get("cve-url")] if classification.get("cve-url") else None,
        ))
    return out


def make_request(target, action, params=None, meta=None):
    req = {
        "contract": REQ,
        "id": str(uuid.uuid4()),
        "target": dict(target or {}),
        "action": action,
        "params": dict(params or {"timeout": 60, "retries": 1}),
        "meta": dict(meta or {}),
    }
    validate_request(req)
    return req


def validate_request(req):
    if req.get("contract") != REQ:
        raise ValueError(f"contract must be {REQ}")
    if not req.get("id"):
        raise ValueError("id missing")
    if req.get("action") not in VALID_ACTIONS:
        raise ValueError(f"unknown action: {req.get('action')}")
    if not isinstance(req.get("target"), dict):
        raise ValueError("target must be an object")
    if not req.get("params") or not isinstance(req["params"], dict):
        raise ValueError("params must be an object")


def make_response(req, status, findings=None, error=None, duration_ms=0):
    res = {
        "contract": RES,
        "id": req["id"],
        "action": req["action"],
        "status": status,
        "duration_ms": duration_ms,
        "findings": findings or {},
        "error": error,
    }
    validate_response(res)
    return res


def validate_response(res):
    if res.get("contract") != RES:
        raise ValueError(f"contract must be {RES}")
    if not res.get("id"):
        raise ValueError("id missing")
    if res.get("status") not in VALID_STATUS:
        raise ValueError(f"unknown status: {res.get('status')}")


def schema():
    return {
        "version": SCHEMA,
        "request": {
            "contract": REQ,
            "id": "uuid string",
            "target": {"ip": "ipv4", "port": "int|null", "scheme": "http|https"},
            "action": sorted(VALID_ACTIONS),
            "params": {"timeout": "int seconds", "retries": "int"},
            "meta": "object",
        },
        "response": {
            "contract": RES,
            "id": "same as request",
            "action": "same as request",
            "status": sorted(VALID_STATUS),
            "duration_ms": "int",
            "findings": CVE_SCHEMA,
            "error": "string|null",
        },
    }


def main():
    args = sys.argv[1:]
    if "--schema" in args or not args:
        print(json.dumps(schema(), ensure_ascii=False, indent=2))
        return
    if "--schema-findings" in args:
        print(json.dumps(CVE_SCHEMA, ensure_ascii=False, indent=2))
        return
    if "--validate" in args:
        i = args.index("--validate")
        with open(args[i + 1], encoding="utf-8") as f:
            data = json.load(f)
        if data.get("contract") == REQ:
            validate_request(data)
            print("valid request")
        elif data.get("contract") == RES:
            validate_response(data)
            print("valid response")
        else:
            print("unknown contract", file=sys.stderr)
            sys.exit(1)
        return
    print("usage: contract.py --schema | --validate <file>", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
