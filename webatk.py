#!/usr/bin/env python3
"""webatk.py — web attack toolkit (authorized targets only).

fuzz (gobuster/ffuf), nuclei manager, passive recon (OSINT), responder
toggle, IOC extraction from pcap, hashcat potfile watcher.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

TOOLS = {
    "gobuster": ["gobuster"],
    "ffuf": ["ffuf"],
    "nuclei": ["nuclei"],
    "subfinder": ["subfinder"],
    "amass": ["amass"],
    "dnsenum": ["dnsenum"],
    "theHarvester": ["theHarvester"],
    "httpx": ["httpx"],
    "responder": ["responder"],
    "tshark": ["tshark"],
}

RECON_SOURCES = ("subfinder", "amass", "dnsenum", "theHarvester")


def which_any(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def check():
    return {key: which_any(names) for key, names in TOOLS.items()}


# ------------------------------------------------------------------ builders
def fuzz_argv(url, wordlist, tool="ffuf", extensions="php,html",
              status="200,204,301,302,403", rate=50, out=None):
    """Return argv for directory fuzzing. url must end with /FUZZ for ffuf."""
    out = out or f"fuzz_{int(time.time())}"
    if tool == "gobuster":
        argv = ["gobuster", "dir", "-u", url, "-w", wordlist,
                "-s", status, "-t", "10", "--delay", "50ms"]
        if extensions:
            argv += ["-x", extensions]
        argv += ["-o", out + ".txt"]
        return argv
    target = url if url.endswith("/FUZZ") else url.rstrip("/") + "/FUZZ"
    argv = ["ffuf", "-u", target, "-w", wordlist, "-mc", status,
            "-rate", str(rate), "-of", "json", "-o", out + ".json"]
    return argv


def nuclei_argv(targets, severity="low,medium,high,critical", tags=None,
                rate=50, out=None, jsonl=True):
    """nuclei scan argv. targets: url, host or list of them."""
    out = out or f"nuclei_{int(time.time())}"
    argv = ["nuclei", "-severity", severity, "-rate-limit", str(rate),
            "-c", "25", "-silent"]
    if jsonl:
        argv += ["-jsonl", "-o", out + ".jsonl"]
    else:
        argv += ["-o", out + ".txt"]
    if tags:
        argv += ["-tags", tags]
    if isinstance(targets, str):
        targets = [targets]
    for t in targets:
        argv += ["-u", t]
    return argv


def nuclei_update_argv():
    return ["nuclei", "-update-templates"]


def recon_argv(domain, sources=("subfinder",), outdir=None):
    """Return [(label, argv)] for passive recon + httpx probe."""
    outdir = outdir or f"recon_{domain}_{int(time.time())}"
    cmds = []
    if "subfinder" in sources:
        cmds.append(("subfinder", ["subfinder", "-d", domain, "-silent",
                                   "-o", os.path.join(outdir, "subs.txt")]))
    if "amass" in sources:
        cmds.append(("amass", ["amass", "enum", "-passive", "-d", domain,
                               "-o", os.path.join(outdir, "amass.txt")]))
    if "dnsenum" in sources:
        cmds.append(("dnsenum", ["dnsenum", domain]))
    if "theHarvester" in sources:
        cmds.append(("theHarvester", ["theHarvester", "-d", domain,
                                      "-b", "all", "-f",
                                      os.path.join(outdir, "harv.html")]))
    cmds.append(("httpx", ["httpx", "-l", os.path.join(outdir, "subs.txt"),
                           "-title", "-tech-detect", "-status-code",
                           "-o", os.path.join(outdir, "live.txt")]))
    return cmds


def responder_argv(iface, start=True):
    if start:
        return ["responder", "-I", iface, "-wF"]
    return None  # stop handled via pid


# ------------------------------------------------------------------ runners
def run_tool(argv, timeout=900, dry_run=False):
    tool = os.path.basename(argv[0])
    if which_any([tool]) is None:
        return f"[skip] {tool}: не установлен"
    if dry_run:
        return "[dry] " + " ".join(argv)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"[timeout] {' '.join(argv)}"
    except OSError as exc:
        return f"[error] {exc}"
    return ((proc.stdout or "") + (proc.stderr or "")).rstrip()


def iocs_from_pcap(pcap, max_items=200):
    """Extract URLs / hosts / creds / IPs / DNS from pcap via tshark."""
    if which_any(["tshark"]) is None:
        return {"error": "tshark не установлен"}
    fields = [
        ("urls", "http.request",
         ["-e", "http.host", "-e", "http.request.uri"]),
        ("creds", "http.authorization",
         ["-e", "ip.src", "-e", "http.host", "-e", "http.authorization"]),
        ("dns", "dns.qry.name", ["-e", "dns.qry.name"]),
        ("ips", "", ["-e", "ip.src", "-e", "ip.dst"]),
    ]
    result = {"urls": [], "creds": [], "dns": [], "ips": []}
    for key, filt, extras in fields:
        argv = ["tshark", "-r", pcap, "-T", "fields"]
        if filt:
            argv += ["-Y", filt]
        argv += extras
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=300)
        except Exception as exc:  # noqa: BLE001
            result[key] = [f"[error] {exc}"]
            continue
        lines = sorted({line.strip() for line in
                        (proc.stdout or "").splitlines() if line.strip()})
        if key == "urls":
            lines = [f"http://{line.replace(chr(9), '/')}" for line in lines]
        result[key] = lines[:max_items]
    return result


def hashwatch(potfile, poll=5, once=False):
    """Yield new lines from hashcat potfile."""
    seen = 0
    while True:
        lines = []
        if os.path.exists(potfile):
            with open(potfile, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        if len(lines) > seen:
            for line in lines[seen:]:
                yield line
            seen = len(lines)
        if once:
            return
        time.sleep(poll)


# ------------------------------------------------------------------ cli
def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")

    p_fuzz = sub.add_parser("fuzz")
    p_fuzz.add_argument("--url", required=True)
    p_fuzz.add_argument("--wordlist", required=True)
    p_fuzz.add_argument("--tool", choices=["ffuf", "gobuster"],
                        default="ffuf")
    p_fuzz.add_argument("--ext", default="php,html")
    p_fuzz.add_argument("--status", default="200,204,301,302,403")
    p_fuzz.add_argument("--rate", type=int, default=50)
    p_fuzz.add_argument("--run", action="store_true")

    p_nuc = sub.add_parser("nuclei")
    p_nuc.add_argument("--targets", required=True)
    p_nuc.add_argument("--severity",
                       default="low,medium,high,critical")
    p_nuc.add_argument("--tags")
    p_nuc.add_argument("--rate", type=int, default=50)
    p_nuc.add_argument("--run", action="store_true")

    sub.add_parser("nuclei-update")

    p_rec = sub.add_parser("recon")
    p_rec.add_argument("--domain", required=True)
    p_rec.add_argument("--sources", default="subfinder",
                       help="comma: subfinder,amass,dnsenum,theHarvester")
    p_rec.add_argument("--run", action="store_true")

    p_resp = sub.add_parser("responder")
    p_resp.add_argument("--iface", required=True)
    p_resp.add_argument("--run", action="store_true")

    p_ioc = sub.add_parser("iocs")
    p_ioc.add_argument("--pcap", required=True)

    p_hw = sub.add_parser("hashwatch")
    p_hw.add_argument("--potfile", required=True)
    p_hw.add_argument("--poll", type=int, default=5)

    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.check or not args.cmd:
        print(json.dumps(check(), ensure_ascii=False, indent=2))
        return

    if args.cmd == "fuzz":
        argv = fuzz_argv(args.url, args.wordlist, args.tool, args.ext,
                         args.status, args.rate)
        print(run_tool(argv, dry_run=not args.run))
    elif args.cmd == "nuclei":
        argv = nuclei_argv(args.targets.split(","), args.severity,
                           args.tags, args.rate)
        print(run_tool(argv, dry_run=not args.run))
    elif args.cmd == "nuclei-update":
        print(run_tool(nuclei_update_argv(), timeout=1800))
    elif args.cmd == "recon":
        sources = tuple(s for s in args.sources.split(",")
                        if s in RECON_SOURCES) or ("subfinder",)
        for label, argv in recon_argv(args.domain, sources):
            print(f"===== {label} =====")
            print(run_tool(argv, dry_run=not args.run))
    elif args.cmd == "responder":
        argv = responder_argv(args.iface)
        print(run_tool(argv, dry_run=not args.run))
    elif args.cmd == "iocs":
        print(json.dumps(iocs_from_pcap(args.pcap),
                         ensure_ascii=False, indent=2))
    elif args.cmd == "hashwatch":
        for line in hashwatch(args.potfile, args.poll):
            print(line, flush=True)


if __name__ == "__main__":
    main()
