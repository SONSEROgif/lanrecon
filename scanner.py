#!/usr/bin/env python3
"""scanner.py — pick native netscan (Rust) or Python fallback and run modes."""
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RUST_CANDIDATES = [
    os.path.join(HERE, "rust", "netscan"),
    os.path.join(HERE, "netscan"),
]


def backend():
    for path in RUST_CANDIDATES:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return ("rust", path)
    which = shutil.which("netscan")
    if which:
        return ("rust", which)
    return ("py", sys.executable)


def _run(args, timeout=300):
    kind, path = backend()
    if kind == "rust":
        cmd = [path] + args
    else:
        cmd = [path, os.path.join(HERE, "netscan.py")] + args
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or "").strip()[:300] or "netscan failed")
    return json.loads(p.stdout)


def discover(cidr, timeout_ms=400):
    return _run(["--mode", "discover", "--cidr", cidr,
                 "--timeout-ms", str(timeout_ms)])


def scan(cidr, ports="22,80,443", timeout_ms=400):
    return _run(["--mode", "scan", "--cidr", cidr, "--ports", ports,
                 "--timeout-ms", str(timeout_ms)])


def arp():
    return _run(["--mode", "arp"])


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["discover", "scan", "arp"])
    ap.add_argument("--cidr", default="192.168.1.0/24")
    ap.add_argument("--ports", default="22,80,443")
    a = ap.parse_args()
    if a.mode == "discover":
        print(json.dumps(discover(a.cidr), ensure_ascii=False))
    elif a.mode == "scan":
        print(json.dumps(scan(a.cidr, a.ports), ensure_ascii=False))
    else:
        print(json.dumps(arp(), ensure_ascii=False))
