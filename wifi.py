#!/usr/bin/env python3
"""wifi.py — Wi-Fi audit helpers (OWN network only).

Scan APs (iw/nmcli), WPS status (wash), capture handshake/PMKID
(hcxdumptool), convert to 22000 (hcxpcapngtool), hashcat plan and
8-digit mask attack.

Capture is gated by wifi_scope.json {"bssids": ["aa:bb:..."]}.

usage:
    python3 wifi.py --check
    python3 wifi.py --scan --iface wlan0
    python3 wifi.py --wps  --iface wlan0mon
    python3 wifi.py --capture --iface wlan0mon --bssid AA:BB:... --out cap.pcapng --duration 60
    python3 wifi.py --convert --pcap cap.pcapng --hash hash.hc22000
    python3 wifi.py --plan --hash hash.hc22000
    python3 wifi.py --mask-crack --hash hash.hc22000 --mask-digits 8
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WIFI_SCOPE = os.path.join(HERE, "wifi_scope.json")

TOOLS = {
    "iw": ["iw"],
    "nmcli": ["nmcli"],
    "wash": ["wash"],
    "reaver": ["reaver"],
    "hcxdumptool": ["hcxdumptool"],
    "hcxpcapngtool": ["hcxpcapngtool"],
    "airodump-ng": ["airodump-ng"],
    "aireplay-ng": ["aireplay-ng"],
    "airmon-ng": ["airmon-ng"],
    "hashcat": ["hashcat"],
}


def which_any(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def check():
    return {key: which_any(names) for key, names in TOOLS.items()}


# ------------------------------------------------------------------ parsers
def parse_iw_scan(text):
    """Parse `iw dev <if> scan` output into AP dicts."""
    aps, cur = [], None
    for line in text.splitlines():
        if line.startswith("BSS "):
            if cur:
                aps.append(cur)
            bssid = line.split()[1].split("(")[0]
            cur = {"bssid": bssid.lower(), "ssid": "", "signal": None,
                   "channel": None, "security": "open", "wps": False}
            continue
        if cur is None:
            continue
        stripped = line.strip()
        if stripped.startswith("SSID:"):
            cur["ssid"] = stripped[len("SSID:"):].strip()
        elif stripped.startswith("signal:"):
            m = re.search(r"signal:\s*(-?\d+)", stripped)
            if m:
                cur["signal"] = int(m.group(1))
        elif stripped.startswith("DS Parameter set: channel"):
            m = re.search(r"channel\s*(\d+)", stripped)
            if m:
                cur["channel"] = int(m.group(1))
        elif stripped.startswith("RSN:"):
            cur["security"] = "wpa2"
        elif stripped.startswith("WPA:") and cur["security"] == "open":
            cur["security"] = "wpa"
        elif stripped.startswith("WPS:"):
            cur["wps"] = True
    if cur:
        aps.append(cur)
    return aps


def parse_wash(text):
    """Parse `wash -i <if>` output."""
    out = []
    pattern = re.compile(
        r"^([0-9A-Fa-f:]{17})\s+(\d+)\s+(-?\d+)\s+([\d.]+)\s+(\w+)\s+(.*)$")
    for line in text.splitlines():
        m = pattern.match(line.strip())
        if m:
            bssid, ch, rssi, wps, locked, rest = m.groups()
            out.append({"bssid": bssid.lower(), "channel": int(ch),
                        "rssi": int(rssi), "wps": wps,
                        "locked": locked, "essid": rest.strip()})
    return out


# ------------------------------------------------------------------ scope
def load_wifi_scope(path=WIFI_SCOPE):
    if not os.path.exists(path):
        return {"bssids": []}
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {"bssids": []}


def bssid_allowed(bssid, path=WIFI_SCOPE):
    allowed = {b.lower() for b in load_wifi_scope(path).get("bssids", [])}
    if bssid.lower() in allowed:
        return True, f"{bssid} ∈ wifi_scope"
    return False, (f"{bssid} вне wifi_scope — добавь BSSID в "
                   f"wifi_scope.json (только своя точка!)")


# ------------------------------------------------------------------ commands
def cmd_scan(iface):
    iw = which_any(TOOLS["iw"])
    if iw:
        return [iw, "dev", iface, "scan"]
    nmcli = which_any(TOOLS["nmcli"])
    if nmcli:
        return [nmcli, "-t", "-f", "BSSID,SSID,SIGNAL,CHAN,SECURITY",
                "dev", "wifi", "list"]
    return None


def cmd_wps(iface):
    wash = which_any(TOOLS["wash"])
    return [wash, "-i", iface] if wash else None


def cmd_capture(iface, out):
    tool = which_any(TOOLS["hcxdumptool"])
    if not tool:
        return None
    return [tool, "-i", iface, "-w", out, "--enable_status=1"]


def cmd_convert(pcap, out):
    tool = which_any(TOOLS["hcxpcapngtool"])
    return [tool, "-o", out, pcap] if tool else None


def cmd_monitor(iface):
    tool = which_any(TOOLS["airmon-ng"])
    return [tool, "start", iface] if tool else None


def cmd_stop_monitor(mon_iface):
    tool = which_any(TOOLS["airmon-ng"])
    return [tool, "stop", mon_iface] if tool else None


def parse_airmon_start(text):
    """Extract monitor interface name from airmon-ng start output."""
    m = re.search(r"monitor mode[^\n]*on\s+(\S+)", text)
    if m:
        return m.group(1)
    return None


def mask_argv(hash_path, digits=8, potfile=None):
    mask = "?d" * digits
    cmd = ["hashcat", "-m", "22000", hash_path, "-a", "3", mask]
    if potfile:
        cmd += ["--potfile-path", potfile]
    return cmd


def plan_commands(hash_path):
    return {
        "dictionary": (f"hashcat -m 22000 {hash_path} "
                       f"/usr/share/wordlists/rockyou.txt"),
        "rules": (f"hashcat -m 22000 {hash_path} "
                  f"/usr/share/wordlists/rockyou.txt "
                  f"-r /usr/share/hashcat/rules/best64.rule"),
        "mask_8_digits": (f"hashcat -m 22000 {hash_path} -a 3 "
                          f"?d?d?d?d?d?d?d?d"),
        "show": f"hashcat -m 22000 {hash_path} --show",
    }


def run_capture(iface, bssid, out, duration):
    ok, reason = bssid_allowed(bssid)
    if not ok:
        print(json.dumps({"status": "refused", "reason": reason},
                         ensure_ascii=False))
        return 2
    cmd = cmd_capture(iface, out)
    if not cmd:
        print(json.dumps({"status": "error",
                          "reason": "hcxdumptool не установлен"},
                         ensure_ascii=False))
        return 1
    print(json.dumps({"status": "capturing", "bssid": bssid,
                      "out": out, "duration": duration,
                      "cmd": " ".join(cmd)}, ensure_ascii=False))
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        time.sleep(max(1, duration))
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    print(json.dumps({"status": "done", "out": out,
                      "exists": os.path.exists(out)}, ensure_ascii=False))
    return 0


def run_pipeline(iface, bssid, pcap, hash_path, duration, digits):
    """capture -> convert to 22000 -> hashcat mask (digits)."""
    ok, reason = bssid_allowed(bssid)
    if not ok:
        print(json.dumps({"status": "refused", "reason": reason},
                         ensure_ascii=False))
        return 2
    rc = run_capture(iface, bssid, pcap, duration)
    if rc != 0:
        return rc
    cmd = cmd_convert(pcap, hash_path)
    if not cmd:
        print(json.dumps({"status": "error",
                          "reason": "hcxpcapngtool не установлен"},
                         ensure_ascii=False))
        return 1
    subprocess.call(cmd)
    if not os.path.exists(hash_path) or os.path.getsize(hash_path) == 0:
        print(json.dumps({"status": "no-hash",
                          "reason": "в захвате нет handshake/PMKID"},
                         ensure_ascii=False))
        return 1
    mask_cmd = mask_argv(hash_path, digits)
    print(json.dumps({"status": "cracking",
                      "cmd": " ".join(mask_cmd)}, ensure_ascii=False))
    return subprocess.call(mask_cmd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--wps", action="store_true")
    ap.add_argument("--capture", action="store_true")
    ap.add_argument("--convert", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--mask-crack", action="store_true")
    ap.add_argument("--pipeline", action="store_true")
    ap.add_argument("--monitor", action="store_true")
    ap.add_argument("--stop-monitor", action="store_true")
    ap.add_argument("--iface", default="wlan0")
    ap.add_argument("--bssid", default="")
    ap.add_argument("--out", default="capture.pcapng")
    ap.add_argument("--pcap", default="capture.pcapng")
    ap.add_argument("--hash", default="hash.hc22000")
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--mask-digits", type=int, default=8)
    ap.add_argument("--potfile")
    args = ap.parse_args()

    if args.check:
        print(json.dumps(check(), ensure_ascii=False, indent=2))
        return

    if args.monitor:
        cmd = cmd_monitor(args.iface)
        if not cmd:
            sys.exit("airmon-ng не установлен")
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=60)
        raw = (proc.stdout or "") + (proc.stderr or "")
        monitor = parse_airmon_start(raw)
        print(json.dumps({"started": True, "iface": args.iface,
                          "monitor": monitor, "raw": raw[:1500]},
                         ensure_ascii=False))
        return

    if args.stop_monitor:
        cmd = cmd_stop_monitor(args.iface)
        if not cmd:
            sys.exit("airmon-ng не установлен")
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=60)
        raw = (proc.stdout or "") + (proc.stderr or "")
        print(json.dumps({"stopped": True, "iface": args.iface,
                          "raw": raw[:1500]}, ensure_ascii=False))
        return

    if args.scan:
        cmd = cmd_scan(args.iface)
        if not cmd:
            sys.exit("iw/nmcli не установлены")
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=120)
        if "iw" in cmd[0]:
            print(json.dumps({"aps": parse_iw_scan(proc.stdout),
                              "raw": proc.stdout[:2000]}, ensure_ascii=False))
        else:
            print(json.dumps({"raw": proc.stdout[:4000]}, ensure_ascii=False))
        return

    if args.wps:
        cmd = cmd_wps(args.iface)
        if not cmd:
            sys.exit("wash не установлен")
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=120)
        print(json.dumps({"aps": parse_wash(proc.stdout)}, ensure_ascii=False))
        return

    if args.capture:
        if not args.bssid:
            sys.exit("нужен --bssid")
        sys.exit(run_capture(args.iface, args.bssid, args.out,
                             args.duration))

    if args.convert:
        cmd = cmd_convert(args.pcap, args.hash)
        if not cmd:
            sys.exit("hcxpcapngtool не установлен")
        rc = subprocess.call(cmd)
        print(json.dumps({"status": "ok" if rc == 0 else "fail",
                          "hash": args.hash}, ensure_ascii=False))
        sys.exit(rc)

    if args.plan:
        print(json.dumps(plan_commands(args.hash), ensure_ascii=False,
                         indent=2))
        return

    if args.pipeline:
        if not args.bssid:
            sys.exit("нужен --bssid")
        sys.exit(run_pipeline(args.iface, args.bssid, args.out, args.hash,
                              args.duration, args.mask_digits))

    if args.mask_crack:
        if not which_any(TOOLS["hashcat"]):
            sys.exit("hashcat не установлен")
        cmd = mask_argv(args.hash, args.mask_digits, args.potfile)
        print(json.dumps({"cracking": True, "cmd": " ".join(cmd),
                          "note": "8 цифр = 10^8 кандидатов"},
                         ensure_ascii=False))
        sys.exit(subprocess.call(cmd))

    ap.print_help()


if __name__ == "__main__":
    main()
