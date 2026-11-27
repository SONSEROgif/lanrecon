#!/usr/bin/env python3
"""deps.py — check / install missing tools (Kali apt + pip).

usage:
    python3 deps.py --list
    python3 deps.py --install            # prints commands (dry)
    python3 deps.py --install --yes      # runs apt/pip (needs root/network)
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_vendor = os.path.join(HERE, "vendor")
if _vendor not in sys.path and os.path.isdir(_vendor):
    sys.path.insert(0, _vendor)

# tool -> apt package
APT_PKGS = {
    "nmap": "nmap",
    "arp-scan": "arp-scan",
    "tcpdump": "tcpdump",
    "tshark": "tshark",
    "httpx": "httpx-toolkit",
    "nuclei": "nuclei",
    "gobuster": "gobuster",
    "ffuf": "ffuf",
    "subfinder": "subfinder",
    "amass": "amass",
    "dnsenum": "dnsenum",
    "theHarvester": "theharvester",
    "spiderfoot": "spiderfoot",
    "responder": "responder",
    "sqlmap": "sqlmap",
    "searchsploit": "exploitdb",
    "enum4linux": "enum4linux",
    "ssh-audit": "ssh-audit",
    "bettercap": "bettercap",
    "arpspoof": "dsniff",
    "dig": "dnsutils",
    "hashcat": "hashcat",
    "hcxdumptool": "hcxdumptool",
    "hcxpcapngtool": "hcxpcapngtool",
    "airmon-ng": "aircrack-ng",
    "r2": "radare2",
    "rabin2": "radare2",
    "binwalk": "binwalk",
    "exiftool": "libimage-exiftool-perl",
    "rclone": "rclone",
}

PIP_PKGS = {
    "scapy": "scapy",
    "maxminddb": "maxminddb",
    "customtkinter": "customtkinter",
    "tkinterdnd2": "tkinterdnd2",
}

BINNAMES = {
    "httpx": ["httpx", "httpx-toolkit"],
    "enum4linux": ["enum4linux", "enum4linux-ng"],
    "theHarvester": ["theHarvester", "theharvester"],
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
            try:
                __import__(mod)
                present[mod] = f"vendor:{mod}"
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
