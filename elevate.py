#!/usr/bin/env python3
"""elevate.py — root helpers for lanrecon.

Privileged commands (scan / wifi / mitm / dashboard) automatically re-exec
themselves via `sudo -E` when not running as root. Use --no-root to opt out.
"""
import os
import shutil
import sys

ROOT_COMMANDS = {"scan", "wifi", "mitm", "dashboard"}


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def command_needs_root(command):
    return command in ROOT_COMMANDS


def elevate_argv(argv, python=None):
    """Build the `sudo -E python <argv...>` command list."""
    python = python or sys.executable
    return ["sudo", "-E", python] + list(argv)


def ensure_root(argv):
    """Re-exec argv via sudo if needed. Returns None when already root."""
    if is_root():
        return None
    if shutil.which("sudo") is None:
        sys.exit("нужен root: запусти через sudo (или установи sudo)")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("нужен root, но нет TTY для ввода пароля sudo: "
                 "запусти в терминале через sudo")
    print("[elevate] требуется root — запрашиваю sudo ...", file=sys.stderr)
    os.execvp("sudo", ["sudo", "-E", sys.executable] + list(argv))
