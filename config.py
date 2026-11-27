#!/usr/bin/env python3
"""config.py — lanrecon configuration loader.

Reads lanrecon.conf.json, falling back to defaults.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PATH = os.path.join(HERE, "lanrecon.conf.json")

DEFAULTS = {
    "iface": "wlan1",
    "cidr": "192.168.31.0/24",
    "scope": "scope.json",
    "db": "findings.db",
    "wifi_scope": "wifi_scope.json",
    "wordlist": "/usr/share/wordlists/rockyou.txt",
    "hashcat": "hashcat",
    "cloud_remote": "",
    "telegram_token": "",
    "telegram_chat": "",
    "webhook_url": "",
}


def load(path=None):
    path = path or DEFAULT_PATH
    data = dict(DEFAULTS)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data.update(json.load(f))
        except Exception:  # noqa: BLE001
            pass
    return data


def main():
    print(json.dumps(load(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
