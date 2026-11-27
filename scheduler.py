#!/usr/bin/env python3
"""scheduler.py — scheduled scans + diff alerts (Telegram/webhook).

scan_schedule.json: [{"id": 1, "cron": "30 3 * * *", "profile":
"Normal", "cidr": "", "enabled": true}]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TASKS_FILE = os.path.join(HERE, "scan_schedule.json")

PROFILES = {
    "Safe": [],
    "Normal": ["--web"],
    "Aggressive": ["--mode", "full", "--vuln", "--web", "--nuclei",
                   "--searchsploit"],
}


def load_tasks():
    if not os.path.exists(TASKS_FILE):
        return []
    try:
        with open(TASKS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save_tasks(tasks):
    with open(TASKS_FILE, "w", encoding="utf-8") as f:
        json.dump(tasks, f, ensure_ascii=False, indent=2)


def _field_ok(spec, value):
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if part == "*":
            return True
        if part.startswith("*/"):
            step = int(part[2:])
            if value % step == 0:
                return True
            continue
        if "-" in part:
            low, high = part.split("-", 1)
            if int(low) <= value <= int(high):
                return True
            continue
        if part.isdigit() and int(part) == value:
            return True
    return False


def cron_matches(spec, now=None):
    """5-field cron match (min hour day month weekday)."""
    now = now or time.localtime()
    try:
        minute, hour, day, month, weekday = spec.split()
    except ValueError:
        return False
    return (_field_ok(minute, now.tm_min)
            and _field_ok(hour, now.tm_hour)
            and _field_ok(day, now.tm_mday)
            and _field_ok(month, now.tm_mon)
            and _field_ok(weekday, (now.tm_wday + 1) % 7))  # cron: 0=Sun


def notify(message):
    """Send alert via Telegram or webhook (config keys)."""
    import config as cfg
    conf = cfg.load()
    sent = []
    token = conf.get("telegram_token")
    chat = conf.get("telegram_chat")
    if token and chat:
        url = (f"https://api.telegram.org/bot{token}/sendMessage")
        data = urllib.parse.urlencode(
            {"chat_id": chat, "text": message}).encode()
        try:
            urllib.request.urlopen(url, data=data, timeout=10)
            sent.append("telegram")
        except Exception as exc:  # noqa: BLE001
            print(f"telegram: {exc}")
    webhook = conf.get("webhook_url")
    if webhook:
        req = urllib.request.Request(
            webhook, data=json.dumps({"text": message}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            sent.append("webhook")
        except Exception as exc:  # noqa: BLE001
            print(f"webhook: {exc}")
    return sent


def run_scan(task, cidr=None):
    import config as cfg
    conf = cfg.load()
    iface = conf.get("iface", "lan1")
    cidr = cidr or task.get("cidr") or conf.get("cidr", "")
    out = f"sched_{task.get('id')}_{int(time.time())}"
    flags = PROFILES.get(task.get("profile", "Normal"), [])
    cmd = [sys.executable, os.path.join(HERE, "lanrecon.py"),
           "--iface", iface, "--cidr", cidr, "--out", out] + flags
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    return proc, os.path.join(HERE, out, "results.json")


def run_due(notify_enabled=True):
    now = time.localtime()
    for task in load_tasks():
        if not task.get("enabled", True):
            continue
        if not cron_matches(task.get("cron", "* * * * *"), now):
            continue
        print(f"[sched] running {task.get('id')}: {task.get('cron')} "
              f"{task.get('profile')}")
        proc, results_path = run_scan(task)
        if proc.returncode != 0 or not os.path.exists(results_path):
            message = f"lanrecon: скан {task.get('id')} упал " \
                      f"(exit {proc.returncode})"
            if notify_enabled:
                notify(message)
            print(message)
            continue
        with open(results_path, encoding="utf-8") as f:
            results = json.load(f)
        try:
            import findings_db
            conn = findings_db.connect(
                os.path.join(HERE, "findings.db"))
            delta = findings_db.diff(conn, results)
            findings_db.record(conn, results)
            conn.close()
            text = (f"lanrecon: скан {task.get('id')} OK, хостов "
                    f"{len(results.get('hosts', []))}. "
                    f"diff: +{len(delta['added_hosts'])} хостов, "
                    f"+{len(delta['added_ports'])} портов, "
                    f"-{len(delta['removed_hosts'])} хостов, "
                    f"-{len(delta['removed_ports'])} портов")
        except Exception as exc:  # noqa: BLE001
            text = f"lanrecon: скан {task.get('id')} OK (diff: {exc})"
        print(text)
        if notify_enabled:
            notify(text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--add", metavar="CRON",
                    help="например '30 3 * * *'")
    ap.add_argument("--profile", default="Normal",
                    choices=sorted(PROFILES))
    ap.add_argument("--cidr", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--remove", type=int)
    ap.add_argument("--enable", type=int)
    ap.add_argument("--disable", type=int)
    ap.add_argument("--run-due", action="store_true")
    ap.add_argument("--no-notify", action="store_true")
    args = ap.parse_args()

    if args.list or (not args.add and not args.remove and not args.run_due
                     and args.enable is None and args.disable is None):
        print(json.dumps(load_tasks(), ensure_ascii=False, indent=2))
        return
    if args.add:
        tasks = load_tasks()
        next_id = max((t.get("id", 0) for t in tasks), default=0) + 1
        tasks.append({"id": next_id, "cron": args.add,
                      "profile": args.profile, "cidr": args.cidr,
                      "enabled": True})
        save_tasks(tasks)
        print(f"добавлена задача {next_id}: {args.add} "
              f"{args.profile}")
    if args.remove:
        tasks = [t for t in load_tasks() if t.get("id") != args.remove]
        save_tasks(tasks)
        print(f"удалена задача {args.remove}")
    if args.enable is not None:
        tasks = load_tasks()
        for t in tasks:
            if t.get("id") == args.enable:
                t["enabled"] = True
        save_tasks(tasks)
        print(f"включена {args.enable}")
    if args.disable is not None:
        tasks = load_tasks()
        for t in tasks:
            if t.get("id") == args.disable:
                t["enabled"] = False
        save_tasks(tasks)
        print(f"выключена {args.disable}")
    if args.run_due:
        run_due(notify_enabled=not args.no_notify)


if __name__ == "__main__":
    main()
