#!/usr/bin/env python3
"""pipeline.py — rule-based conditional pipeline (enumeration only, linear).

Reads results.json, builds a plan of explicit next actions and can execute
them one at a time. Each step is gated:
  - by tool availability (preflight)
  - by the success of its required predecessor (analytics)

Actions are enumeration/validation only (httpx, nuclei, enum4linux, ssh-audit).
No exploitation is auto-run.

usage:
    python3 pipeline.py --results recon_x/results.json --plan
    python3 pipeline.py --results recon_x/results.json --execute
"""
import argparse
import json
import shutil
import subprocess
import sys

ACTION_TOOLS = {
    "web": ["httpx", "httpx-toolkit"],
    "nuclei": ["nuclei"],
    "smb": ["enum4linux-ng", "enum4linux"],
    "ssh": ["ssh-audit"],
}

WEB_PORTS = {"80", "443", "3000", "3001", "8008", "8080", "8443"}
WEB_NAMES = {"http", "https", "http-proxy", "ssl"}


def which_any(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def tool_ok(action):
    names = ACTION_TOOLS.get(action)
    if not names:
        return True
    return which_any(names) is not None


def build_cmd(step):
    ip = step["host"]
    action = step["action"]
    port = step.get("port")
    scheme = "https" if str(port) in ("443", "8443") else "http"
    if action == "web":
        tool = which_any(ACTION_TOOLS["web"])
        url = f"{scheme}://{ip}" + (f":{port}" if port else "")
        return [tool, "-u", url, "-silent", "-title", "-tech-detect",
                "-status-code"]
    if action == "nuclei":
        tool = which_any(ACTION_TOOLS["nuclei"])
        url = f"{scheme}://{ip}" + (f":{port}" if port else "")
        return [tool, "-u", url, "-severity",
                "low,medium,high,critical"]
    if action == "smb":
        tool = which_any(ACTION_TOOLS["smb"])
        return [tool, "-A", ip]
    if action == "ssh":
        tool = which_any(ACTION_TOOLS["ssh"])
        return [tool, f"{ip}:{port or 22}"]
    return None


def plan(hosts):
    steps = []
    for host in hosts:
        ip = host.get("ip")
        if not ip:
            continue
        ports = {str(p.get("port")): p for p in host.get("ports", [])}
        names = {p.get("name") for p in host.get("ports", [])}

        web = [p for p in host.get("ports", [])
               if str(p.get("port")) in WEB_PORTS
               or (p.get("name") in WEB_NAMES)]
        if web:
            port = web[0].get("port")
            steps.append({"host": ip, "action": "web", "port": port,
                          "requires": None,
                          "reason": f"найден веб-порт {port}"})
            steps.append({"host": ip, "action": "nuclei", "port": port,
                          "requires": "web",
                          "reason": "CVE-проверка после успешного web"})

        if "445" in ports or "139" in ports or "smb" in names:
            steps.append({"host": ip, "action": "smb", "port": None,
                          "requires": None, "reason": "открыт SMB"})

        if "22" in ports or "ssh" in names:
            steps.append({"host": ip, "action": "ssh",
                          "port": ports.get("22", {}).get("port") or 22,
                          "requires": None, "reason": "открыт SSH"})
    return steps


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args()

    with open(args.results, encoding="utf-8") as f:
        hosts = json.load(f).get("hosts", [])

    steps = plan(hosts)
    for step in steps:
        step["tool_ok"] = tool_ok(step["action"])

    out = {"steps": steps, "count": len(steps),
           "note": "enumeration only; linear, one command at a time"}
    print(json.dumps(out, ensure_ascii=False, indent=2))

    if not args.execute:
        return

    done = set()
    for step in steps:
        key = (step["host"], step["action"])
        req = step.get("requires")
        if req and (step["host"], req) not in done:
            print(f"[skip] {step['action']} {step['host']}: "
                  f"нет успешного шага '{req}'", file=sys.stderr)
            continue
        if not step["tool_ok"]:
            print(f"[skip] {step['action']} {step['host']}: "
                  f"инструмент не установлен", file=sys.stderr)
            continue
        cmd = build_cmd(step)
        if not cmd:
            continue
        print(f"[run] {' '.join(cmd)}", file=sys.stderr)
        p = subprocess.run(cmd, capture_output=True, text=True)
        # analytics: web counts as success only if it returned live data
        ok = p.returncode == 0 and (
            step["action"] != "web" or bool(p.stdout.strip()))
        if ok:
            done.add(key)
        print(f"[{'ok' if ok else 'fail'}] {step['action']} {step['host']}",
              file=sys.stderr)
        if p.stdout.strip():
            print(p.stdout[:2000])

    print(json.dumps({"executed": len(done)}, ensure_ascii=False),
          file=sys.stderr)


if __name__ == "__main__":
    main()
