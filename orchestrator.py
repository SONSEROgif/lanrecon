#!/usr/bin/env python3
"""orchestrator.py — reference orchestrator core implementing the contract.

Implements: phase steps, gates (tool + predecessor + analytics), state,
timeouts, retries, JSONL logs and a JSON report. This is the executable
spec that the Rust core must mirror.

ONLY for authorized targets / your own devices.

usage:
    python3 orchestrator.py --from-results recon_x/results.json --plan
    python3 orchestrator.py --from-results recon_x/results.json --dry-run
    python3 orchestrator.py --from-results recon_x/results.json --run --outdir orch
"""
import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import time

import contract
import findings_db
import scope as scope_mod
import service_actions

WEB_PORTS = {"80", "443", "3000", "3001", "8008", "8080", "8443"}
WEB_NAMES = {"http", "https", "http-proxy", "ssl"}

# action -> tool key inside service_actions.TOOLS
ACTION_TOOL = {
    "web": "httpx",
    "nuclei": "nuclei",
    "smb": "enum4linux",
    "ssh": "ssh-audit",
    "dns": "dig",
    "ldap": "ldapsearch",
    "rdp": "nmap",
    "snmp": "snmpwalk",
    "tls": "sslscan",
}


def tool_ok(action):
    key = ACTION_TOOL.get(action)
    if not key:
        return True
    names = service_actions.TOOLS.get(key)
    if not names:
        return True
    return service_actions.which_any(names) is not None


def action_findings(action, stdout, host="", port=None):
    """Map raw worker output to contract findings (CVE for nuclei)."""
    if action == "nuclei":
        cves = contract.parse_nuclei_jsonl(stdout or "", host, port)
        return {"cves": cves}
    return {"stdout": (stdout or "")[:4000]}


def build_steps(hosts):
    steps = []
    for host in hosts:
        ip = host.get("ip")
        if not ip:
            continue
        ports = {str(p.get("port")): p for p in host.get("ports", [])}
        names = {p.get("name") for p in host.get("ports", [])}
        web = [p for p in host.get("ports", [])
               if str(p.get("port")) in WEB_PORTS or p.get("name") in WEB_NAMES]
        if web:
            port = web[0].get("port")
            steps.append({"host": ip, "action": "web", "port": port,
                          "requires": None, "phase": "web",
                          "reason": f"веб-порт {port}"})
            steps.append({"host": ip, "action": "nuclei", "port": port,
                          "requires": "web", "phase": "vuln",
                          "reason": "CVE после успешного web"})
        if "445" in ports or "139" in ports or "smb" in names:
            steps.append({"host": ip, "action": "smb", "port": None,
                          "requires": None, "phase": "smb",
                          "reason": "открыт SMB"})
        if "22" in ports or "ssh" in names:
            steps.append({"host": ip, "action": "ssh",
                          "port": ports.get("22", {}).get("port") or 22,
                          "requires": None, "phase": "ssh",
                          "reason": "открыт SSH"})
        if "389" in ports or "636" in ports or "ldap" in names:
            steps.append({"host": ip, "action": "ldap",
                          "port": ports.get("389", {}).get("port") or 389,
                          "requires": None, "phase": "ldap",
                          "reason": "открыт LDAP"})
        if "3389" in ports or "ms-wbt-server" in names:
            steps.append({"host": ip, "action": "rdp",
                          "port": ports.get("3389", {}).get("port") or 3389,
                          "requires": None, "phase": "rdp",
                          "reason": "открыт RDP"})
        if "161" in ports or "snmp" in names:
            steps.append({"host": ip, "action": "snmp", "port": None,
                          "requires": None, "phase": "snmp",
                          "reason": "открыт SNMP"})
        if "443" in ports or "8443" in ports or "https" in names:
            steps.append({"host": ip, "action": "tls",
                          "port": ports.get("443", {}).get("port") or 443,
                          "requires": None, "phase": "tls",
                          "reason": "TLS-порт"})
    return steps


class Orchestrator:
    def __init__(self, hosts, outdir="orch_out", dry=False,
                 retries=1, timeout=60, scope_path="scope.json", db_path=None):
        self.hosts = hosts
        self.outdir = outdir
        self.dry = dry
        self.retries = retries
        self.timeout = timeout
        self.scope_path = scope_path
        self.db_path = db_path
        self.steps = build_steps(hosts)
        self.done = set()
        self.results = []
        self.log_path = None
        self.log_fh = None

    def open_logs(self):
        import os
        os.makedirs(self.outdir, exist_ok=True)
        self.log_path = os.path.join(self.outdir, "orchestrator.log.jsonl")
        self.log_fh = open(self.log_path, "w", encoding="utf-8")

    def log(self, level, msg, **extra):
        rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"),
               "level": level, "msg": msg}
        rec.update(extra)
        line = json.dumps(rec, ensure_ascii=False)
        if self.log_fh:
            self.log_fh.write(line + "\n")
            self.log_fh.flush()
        print(f"[{level}] {msg}")

    def target_of(self, step):
        scheme = "https" if str(step.get("port")) in ("443", "8443") else "http"
        return {"ip": step["host"], "port": step.get("port"), "scheme": scheme}

    def gate(self, step):
        if self.scope_path:
            allowed, reason = scope_mod.require(
                step["host"], "orchestrator", self.scope_path)
            if not allowed:
                return f"вне scope: {reason}"
        req = step.get("requires")
        if req and (step["host"], req) not in self.done:
            return f"нет успешного шага '{req}'"
        if not tool_ok(step["action"]):
            return "инструмент не установлен"
        return None

    def run_action(self, step):
        req = contract.make_request(
            self.target_of(step), step["action"],
            {"timeout": self.timeout, "retries": self.retries},
            {"phase": step.get("phase")})
        start = time.time()

        if self.dry or step["action"] in ("web", "nuclei"):
            # web/nuclei are simulated in this reference core; Rust core calls them
            findings = {"live": True, "title": "simulated",
                        "tech": ["unknown"]}
            res = contract.make_response(req, "ok", findings,
                                        duration_ms=int((time.time() - start) * 1000))
            self.log("INFO", f"dry-ok {step['action']} {step['host']}",
                     contract=res["contract"], id=req["id"])
            return res

        cmd, err = service_actions.build(step["action"], step["host"],
                                         step.get("port"))
        if err:
            return contract.make_response(req, "skip", error=err)

        last_err = None
        for attempt in range(self.retries + 1):
            try:
                p = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=self.timeout)
                ok = p.returncode == 0
                findings = {"returncode": p.returncode}
                findings.update(action_findings(step["action"],
                                                p.stdout or "",
                                                step["host"], step.get("port")))
                status = "ok" if ok else "fail"
                res = contract.make_response(
                    req, status, findings,
                    duration_ms=int((time.time() - start) * 1000))
                self.log("INFO" if ok else "WARN",
                         f"{status} {step['action']} {step['host']}",
                         attempt=attempt, contract=res["contract"])
                return res
            except subprocess.TimeoutExpired:
                last_err = "timeout"
                self.log("WARN", f"timeout {step['action']} {step['host']}",
                         attempt=attempt)
        return contract.make_response(req, "timeout", error=last_err,
                                      duration_ms=int((time.time() - start) * 1000))

    def execute(self):
        self.open_logs()
        self.log("INFO", f"steps={len(self.steps)} dry={self.dry}")
        for step in self.steps:
            reason = self.gate(step)
            if reason:
                self.log("SKIP", f"{step['action']} {step['host']}: {reason}")
                self.results.append({"host": step["host"],
                                     "action": step["action"],
                                     "status": "skip", "reason": reason})
                continue
            res = self.run_action(step)
            res["host"] = step["host"]
            res["port"] = step.get("port")
            self.results.append(res)
            if res["status"] == "ok":
                self.done.add((step["host"], step["action"]))
        diff_result = None
        if self.db_path:
            try:
                diff_result = findings_db.run_diff_and_record(
                    self.db_path, {"hosts": self.hosts}, self.outdir)
                self.log("INFO",
                         f"db diff: +{len(diff_result['added_hosts'])} хостов, "
                         f"+{len(diff_result['added_ports'])} портов")
            except Exception as exc:  # noqa: BLE001
                self.log("WARN", f"db error: {exc}")

        report = {
            "contract": "lanrecon.orchestration/v1",
            "started": dt.datetime.now().isoformat(timespec="seconds"),
            "steps": len(self.steps),
            "results": self.results,
            "diff": diff_result,
            "summary": {
                "ok": sum(1 for r in self.results if r["status"] == "ok"),
                "fail": sum(1 for r in self.results if r["status"] == "fail"),
                "skip": sum(1 for r in self.results if r["status"] == "skip"),
                "timeout": sum(1 for r in self.results
                               if r["status"] == "timeout"),
            },
        }
        path = os.path.join(self.outdir, "orchestrator_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        self.log("INFO", f"report -> {path}")
        if self.log_fh:
            self.log_fh.close()
        return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-results")
    ap.add_argument("--cidr")
    ap.add_argument("--ports", default="22,80,443,3000,8080,8443")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--outdir", default="orch_out")
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--scope", default="scope.json")
    ap.add_argument("--no-scope", action="store_true")
    ap.add_argument("--db", default=None, help="SQLite findings db")
    ap.add_argument("--chain", help="comma list: web,nuclei,smb,ssh,...")
    args = ap.parse_args()

    if args.from_results:
        with open(args.from_results, encoding="utf-8") as f:
            hosts = json.load(f).get("hosts", [])
    elif args.cidr:
        import scanner
        data = scanner.scan(args.cidr, args.ports)
        hosts = [{"ip": h["ip"], "ports": h["ports"]}
                 for h in data.get("hosts", [])]
    else:
        ap.error("нужен --from-results или --cidr")

    orch = Orchestrator(hosts, outdir=args.outdir, dry=args.dry_run,
                        retries=args.retries, timeout=args.timeout,
                        scope_path=None if args.no_scope else args.scope,
                        db_path=args.db)

    if args.chain:
        import chain as chain_mod
        wanted = chain_mod.parse_csv(args.chain)
        errors = chain_mod.validate(wanted)
        if errors:
            sys.exit("chain: " + "; ".join(errors))
        orch.steps = [s for s in orch.steps if s["action"] in wanted]

    if args.plan:
        plan = [{"host": s["host"], "action": s["action"], "port": s["port"],
                 "requires": s["requires"], "tool_ok": tool_ok(s["action"]),
                 "reason": s["reason"]} for s in orch.steps]
        print(json.dumps({"steps": plan, "count": len(plan)},
                        ensure_ascii=False, indent=2))
        return

    if args.run or args.dry_run:
        orch.execute()
    else:
        print("use --plan | --dry-run | --run", file=sys.stderr)


if __name__ == "__main__":
    main()
