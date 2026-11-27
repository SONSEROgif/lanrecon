#!/usr/bin/env python3
"""parity.py — compare Python reference orchestrator with Rust core.

Both run the same fixture in --dry-run; we compare (host, action, status).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "test_results.json")
RUST_BIN = os.path.join(HERE, "rust", "core", "target", "release",
                        "lanrecon-core")


def normalize(report):
    rows = []
    for res in report.get("results", []):
        rows.append({
            "host": res.get("host", ""),
            "action": res.get("action", ""),
            "status": res.get("status", ""),
        })
    rows.sort(key=lambda r: (r["host"], r["action"]))
    return rows


def run_py():
    outdir = os.path.join(HERE, "parity_py")
    subprocess.run([sys.executable, os.path.join(HERE, "orchestrator.py"),
                    "--from-results", FIXTURE, "--dry-run",
                    "--outdir", outdir], check=True, capture_output=True,
                   text=True)
    with open(os.path.join(outdir, "orchestrator_report.json"),
              encoding="utf-8") as f:
        return json.load(f)


def run_rust():
    cwd = os.path.join(HERE, "parity_rust")
    os.makedirs(cwd, exist_ok=True)
    subprocess.run([RUST_BIN, "--from-results", FIXTURE, "--dry-run"],
                   check=True, capture_output=True, text=True, cwd=cwd)
    with open(os.path.join(cwd, "orchestrator_report.json"),
              encoding="utf-8") as f:
        return json.load(f)


def main():
    if not os.path.exists(FIXTURE):
        sys.exit("missing test_results.json")
    py = normalize(run_py())
    if not os.path.exists(RUST_BIN):
        print("RUST_NOT_BUILT")
        print("python:", json.dumps(py, ensure_ascii=False))
        return 0
    rust = normalize(run_rust())
    if py == rust:
        print("PARITY OK")
        print(json.dumps(py, ensure_ascii=False, indent=2))
        return 0
    print("PARITY MISMATCH")
    print("python:", json.dumps(py, ensure_ascii=False))
    print("rust  :", json.dumps(rust, ensure_ascii=False))
    return 1


if __name__ == "__main__":
    sys.exit(main())
