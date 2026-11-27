#!/usr/bin/env python3
"""deps.py — check / install missing tools (Kali apt + pip).

usage:
    python3 deps.py --list
    python3 deps.py --install            # prints commands (dry)
    python3 deps.py --install --yes      # runs apt/pip (needs root/network)
"""
import argparse
import json
import shutil
import subprocess
import sys

# tool -> apt package
APT_PKGS = {
    "nmap": "nmap",
    "arp-scan": "arp-scan",
    "tcpdump": "tcpdump",
    "tshark": "tshark",
    "httpx": "httpx-toolkit",
    "nuclei": "nuclei",
    "searchsploit": "exploitdb",
    "enum4linux": "enum4linux",
    "ssh-audit": "ssh-audit",
    "bettercap": "bettercap",
    "arpspoof": "dsniff",
    "dig": "dnsutils",
}

PIP_PKGS = {"scapy": "scapy", "maxminddb": "maxminddb"}

BINNAMES = {
    "httpx": ["httpx", "httpx-toolkit"],
    "enum4linux": ["enum4linux", "enum4linux-ng"],
}


def which_any(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def check():
    present, missing = {}, []
    for tool in APT_PKGS:
        path = which_any(BINNAMES.get(tool, [tool]))
        present[tool] = path
        if not path:
            missing.append(tool)
    for mod in PIP_PKGS:
        try:
            __import__(mod)
            present[mod] = f"python:{mod}"
        except Exception:  # noqa: BLE001
            present[mod] = None
            missing.append(mod)
    return {"present": present, "missing": missing}


def install_plan(missing):
    apt = [APT_PKGS[t] for t in missing if t in APT_PKGS]
    pip = [PIP_PKGS[t] for t in missing if t in PIP_PKGS]
    cmds = []
    if apt:
        cmds.append(["sudo", "apt-get", "update"])
        cmds.append(["sudo", "apt-get", "install", "-y"] + apt)
    if pip:
        cmds.append([sys.executable, "-m", "pip", "install"] + pip)
    return cmds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--install", action="store_true")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()

    status = check()
    if args.list or not args.install:
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return

    if not status["missing"]:
        print(json.dumps({"missing": [], "note": "всё установлено"}))
        return

    cmds = install_plan(status["missing"])
    print(json.dumps({"missing": status["missing"],
                      "commands": [" ".join(c) for c in cmds]},
                     ensure_ascii=False, indent=2))
    if not args.yes:
        print("(dry) добавь --yes чтобы выполнить", file=sys.stderr)
        return
    for cmd in cmds:
        print(f"[run] {' '.join(cmd)}", file=sys.stderr)
        subprocess.run(cmd, check=False)


if __name__ == "__main__":
    main()
