#!/usr/bin/env python3
"""scope.py — authorization scope gate + append-only audit log.

scope.json:
    {"cidrs": ["192.168.31.0/24"], "domains": ["example.lan"]}

usage:
    python3 scope.py --show
    python3 scope.py --check 192.168.31.5
"""
import argparse
import ipaddress
import json
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SCOPE = os.path.join(HERE, "scope.json")
AUDIT = os.path.join(HERE, "audit.log")


def load(path=None):
    path = path or DEFAULT_SCOPE
    if not os.path.exists(path):
        return {"cidrs": [], "domains": [],
                "note": "scope.json отсутствует → все цели запрещены"}
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {"cidrs": [], "domains": []}


def resolve(host):
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            return socket.gethostbyname(host)
        except OSError:
            return None


def in_scope(target, scope=None, path=None):
    path = path or DEFAULT_SCOPE
    scope = scope or load(path)
    ip = resolve(target)
    if not ip:
        return False, f"не резолвится: {target}"
    addr = ipaddress.ip_address(ip)
    for cidr in scope.get("cidrs", []):
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True, f"{ip} ∈ {cidr}"
        except ValueError:
            continue
    for domain in scope.get("domains", []):
        if target == domain or target.endswith("." + domain):
            return True, f"домен {domain}"
    return False, f"{ip} вне scope"


def audit(action, target, allowed, reason, path=None):
    path = path or AUDIT
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "action": action,
        "target": target,
        "allowed": allowed,
        "reason": reason,
    }
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return record


def require(target, action="scan", path=None):
    path = path or DEFAULT_SCOPE
    allowed, reason = in_scope(target, path=path)
    audit(action, target, allowed, reason)
    return allowed, reason


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--scope", default=DEFAULT_SCOPE)
    args = ap.parse_args()
    if args.show or not args.check:
        print(json.dumps(load(args.scope), ensure_ascii=False, indent=2))
        return
    ok, reason = require(args.check, "cli-check", args.scope)
    print(json.dumps({"target": args.check, "allowed": ok, "reason": reason},
                     ensure_ascii=False))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
