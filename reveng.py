#!/usr/bin/env python3
"""reveng.py — static binary triage + r2 / Ghidra headless analysis.

Authorized samples only. Static by default; r2/Ghidra do not execute the sample.
Modes: info | strings | elf | binwalk | exif | all | r2 | ghidra | deep
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT_DIR = os.path.join(HERE, "scripts")
GHIDRA_HEADLESS = "/usr/share/ghidra/support/analyzeHeadless"

TOOLS = {
    "file": ["file"],
    "sha256sum": ["sha256sum"],
    "stat": ["stat"],
    "strings": ["strings"],
    "readelf": ["readelf"],
    "objdump": ["objdump"],
    "binwalk": ["binwalk"],
    "exiftool": ["exiftool"],
    "r2": ["r2"],
    "ghidra": [GHIDRA_HEADLESS],
}

MODES = {"info", "strings", "elf", "binwalk", "exif", "all",
         "r2", "ghidra", "deep"}


def which_any(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def check():
    return {key: which_any(names) for key, names in TOOLS.items()}


def r2_argv(path):
    return ["r2", "-q", "-e", "bin.cache=true", "-c",
            "aaa; iI; afl; pdf @ main", path]


def ghidra_argv(path):
    project_dir = tempfile.mkdtemp(prefix="lanrecon_ghidra_")
    return [GHIDRA_HEADLESS, project_dir, "lanrecon",
            "-import", path,
            "-scriptPath", SCRIPT_DIR,
            "-postScript", "Decompile.java",
            "-analysisTimeoutPerFile", "300",
            "-deleteProject"]


def commands_for(path, mode="all"):
    """Return [(label, argv)] for the requested mode (no execution)."""
    cmds = []
    if mode in ("all", "deep", "info"):
        cmds += [("file", ["file", path]),
                 ("sha256", ["sha256sum", path]),
                 ("size", ["stat", "-c", "%s bytes", path])]
    if mode in ("all", "strings", "deep"):
        cmds += [("strings", ["strings", "-a", "-n", "6", path])]
    if mode in ("all", "elf", "deep"):
        cmds += [("elf-header", ["readelf", "-h", path]),
                 ("sections", ["objdump", "-h", path])]
    if mode in ("all", "binwalk", "deep"):
        cmds += [("binwalk", ["binwalk", path])]
    if mode in ("all", "exif", "deep"):
        cmds += [("exiftool", ["exiftool", path])]
    if mode in ("r2", "deep"):
        cmds += [("r2", r2_argv(path))]
    if mode == "ghidra":
        cmds += [("ghidra", ghidra_argv(path))]
    return cmds


def ghidra_env():
    home = os.path.join(HERE, ".ghidra_home")
    os.makedirs(home, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = home
    env["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    tmp = os.path.join(home, "tmp")
    os.makedirs(tmp, exist_ok=True)
    env["TMPDIR"] = tmp
    env["JAVA_TOOL_OPTIONS"] = f"-Djava.io.tmpdir={tmp}"
    java = shutil.which("java")
    if java:
        env["JAVA_HOME"] = os.path.dirname(
            os.path.dirname(os.path.realpath(java)))
    return env


def run_tool(argv, timeout=180, env=None):
    argv0 = argv[0]
    if os.path.isabs(argv0):
        available = os.path.isfile(argv0) and os.access(argv0, os.X_OK)
    else:
        available = which_any([argv0]) is not None
    if not available:
        return f"[skip] {os.path.basename(argv0)}: не установлен"
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return f"[timeout] {' '.join(argv)}"
    except OSError as exc:
        return f"[error] {exc}"
    output = (proc.stdout or "") + (proc.stderr or "")
    return output.rstrip()


def analyze(path, mode="all"):
    if not os.path.isfile(path):
        raise SystemExit(f"файл не найден: {path}")
    results = {}
    for label, argv in commands_for(path, mode):
        timeout = 900 if label == "ghidra" else 180
        env = ghidra_env() if label == "ghidra" else None
        results[label] = run_tool(argv, timeout=timeout, env=env)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--file")
    ap.add_argument("--mode", choices=sorted(MODES), default="all")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.check:
        print(json.dumps(check(), ensure_ascii=False, indent=2))
        return
    if not args.file:
        ap.error("нужен --file")
    results = analyze(args.file, args.mode)
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
        return
    for label, text in results.items():
        print(f"===== {label} =====")
        print(text)
        print()


if __name__ == "__main__":
    main()
