#!/usr/bin/env python3
"""lanrecon_ctk.py — modern CustomTkinter dashboard with a terminal console.

Run:  python3 lanrecon_ctk.py   (or ./lanrecon-dashboard if CTk is installed)
"""
import glob
import json
import math
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import time
import threading
import tkinter as tk
import zipfile
from tkinter import filedialog, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, "vendor")
if os.path.isdir(VENDOR):
    sys.path.insert(0, VENDOR)

try:
    import customtkinter as ctk
except Exception as exc:  # noqa: BLE001
    sys.exit(f"customtkinter не установлен: {exc}\n"
             f"python3 -m pip install --target {VENDOR} customtkinter")

# --- workaround for CustomTkinter 6.0.0: string event.widget in wheel handler
def _patch_ctk_scroll():
    try:
        from customtkinter.windows.widgets.ctk_scrollable_frame import (
            CTkScrollableFrame)
        original = CTkScrollableFrame._check_if_valid_scroll

        def safe(self, widget):
            if isinstance(widget, str):
                try:
                    widget = self.nametowidget(widget)
                except Exception:
                    return False
            return original(self, widget)

        CTkScrollableFrame._check_if_valid_scroll = safe
    except Exception:
        pass


_patch_ctk_scroll()

import chain as chain_mod
import config as cfg
import service_actions as sa

ENGINE = os.path.join(HERE, "lanrecon.py")
SERVICE = os.path.join(HERE, "service_actions.py")
REPORT = os.path.join(HERE, "report.py")
ENRICH = os.path.join(HERE, "enrich.py")
WIFI = os.path.join(HERE, "wifi.py")
MITM = os.path.join(HERE, "mitm.py")
ORCH = os.path.join(HERE, "orchestrator.py")
REVENG = os.path.join(HERE, "reveng.py")
WEBATK = os.path.join(HERE, "webatk.py")
SCHED = os.path.join(HERE, "scheduler.py")

BG = "#0f0f1a"
PANEL = "#171725"
PANEL2 = "#22223a"
BORDER = "#33335a"
FG = "#ececf6"
MUTED = "#8b8baf"
ACCENT = "#8b5cf6"
ACCENT2 = "#22d3ee"
GOLD = "#f59e0b"
PINK = "#ec4899"
GREEN = "#10b981"

ALIASES = {
    "lan": "./lanrecon",
    "scan": "./lanrecon scan",
    "wifi": "./lanrecon wifi",
    "orch": "./lanrecon orch",
    "report": "./lanrecon report",
    "enrich": "./lanrecon enrich",
    "mitm": "./lanrecon mitm",
    "svc": "./lanrecon svc",
    "scope": "./lanrecon scope",
    "deps": "./lanrecon deps",
    "cfg": "./lanrecon config",
}

THEMES = [("#8b5cf6", "#7c3aed"), ("#22d3ee", "#0891b2"),
          ("#ec4899", "#db2777"), ("#10b981", "#059669")]

ORCH_SCRIPTS = os.path.join(HERE, "scripts", "orch_scripts.json")
UI_STATE = os.path.join(HERE, "ui_state.json")


def seed_orch_scripts():
    try:
        os.makedirs(os.path.dirname(ORCH_SCRIPTS), exist_ok=True)
    except OSError:
        pass
    if not os.path.exists(ORCH_SCRIPTS):
        data = {
            "presets": [
                {"name": "Веб-аудит", "chain": ["web", "nuclei"]},
                {"name": "SMB+SSH", "chain": ["smb", "ssh"]},
                {"name": "Полный аудит",
                 "chain": ["web", "nuclei", "smb", "ssh", "ldap", "rdp",
                           "snmp", "tls"]},
                {"name": "CVE-скан", "chain": ["nuclei"]},
            ],
            "scripts": [],
        }
        with open(ORCH_SCRIPTS, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)


def load_orch_scripts():
    seed_orch_scripts()
    try:
        with open(ORCH_SCRIPTS, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"presets": [], "scripts": []}


def save_orch_scripts(data):
    try:
        with open(ORCH_SCRIPTS, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def tag_for(line):
    low = (line or "").lower()
    if any(k in low for k in ("error", "denied", "traceback", "fail",
                              "не установлен", "не найден", "exception")):
        return "err"
    if "cve-" in low:
        return "cve"
    if any(k in low for k in ("warning", "warn", "⚠", "предупрежд")):
        return "warn"
    if line.startswith("$ ") or line.startswith("  →"):
        return "cmd"
    if any(k in low for k in ("[exit 0]", "готово", "успеш", " ok")):
        return "ok"
    return None


class GraphCanvas(tk.Canvas):
    """Interactive network graph on a tk.Canvas."""

    def __init__(self, master, hosts, on_click=None, **kw):
        super().__init__(master, bg=PANEL, highlightthickness=0, **kw)
        self.hosts = hosts
        self.on_click = on_click
        self.nodes = []
        self.bind("<Configure>", lambda e: self.redraw())
        self.bind("<Button-1>", self._click)

    def redraw(self):
        self.delete("all")
        w = self.winfo_width() or 900
        h = self.winfo_height() or 600
        cx, cy = w / 2, h / 2
        self.create_oval(cx - 28, cy - 28, cx + 28, cy + 28,
                         fill=ACCENT, outline="")
        self.create_text(cx, cy, text="GW", fill="white",
                         font=("DejaVu Sans", 10, "bold"))
        self.nodes = []
        n = len(self.hosts)
        for i, host in enumerate(self.hosts):
            ang = 2 * math.pi * i / max(n, 1) - math.pi / 2
            radius = min(w, h) * 0.36
            x = cx + radius * math.cos(ang)
            y = cy + radius * math.sin(ang)
            self.create_line(cx, cy, x, y, fill=BORDER)
            color = ACCENT2 if host.get("ports") else "#4a4a66"
            self.create_oval(x - 16, y - 16, x + 16, y + 16,
                             fill=color, outline="")
            self.create_text(x, y,
                             text=(host.get("ip") or "?").split(".")[-1],
                             fill="#0d0d15",
                             font=("DejaVu Sans", 9, "bold"))
            self.nodes.append((x, y, host))

    def _click(self, event):
        for x, y, host in self.nodes:
            if (event.x - x) ** 2 + (event.y - y) ** 2 <= 20 ** 2:
                if self.on_click:
                    self.on_click(host)
                return


def default_iface():
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:  # noqa: BLE001
        pass
    return None


def list_ifaces():
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:  # noqa: BLE001
        out = ""
    names = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            name = parts[1].split("@")[0]
            if name not in names:
                names.append(name)
    return names or ["wlan0"]


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("LAN Recon — modern")
        self.geometry("1280x820")
        self.configure(fg_color=BG)
        try:
            self.attributes("-alpha", 0.97)
        except tk.TclError:
            pass

        self.results = {"hosts": []}
        self.results_path = None
        self.last_outdir = None
        self.proc = None
        self.busy = False
        self.run_kind = None
        self.q = queue.Queue()
        self.history = []
        self.history_idx = 0
        self.float_win = None
        self.float_events = None
        self.float_log = None
        self.drawer_visible = False
        self._drawer_x = -250
        self._alpha_on = True
        self.theme_idx = 0
        self.accent = ACCENT
        self.hover = "#7c3aed"
        self.themed_buttons = []
        self.palette_history = []
        self.dnd_ok = False
        self.important_only = tk.BooleanVar(value=False)
        self.opts = {key: tk.BooleanVar(value=False) for key in (
            "full", "vuln", "udp", "sniff", "web", "nuclei",
            "searchsploit", "mitm", "geo")}
        self.victim_var = tk.StringVar()
        self.gw_var = tk.StringVar()
        self.orch_opts = {
            key: tk.BooleanVar(value=(key in ("web", "nuclei", "smb", "ssh")))
            for key in ("web", "nuclei", "smb", "ssh", "ldap", "rdp",
                        "snmp", "tls")}
        self.scan_total = 0
        self.scan_done = 0
        self.scan_start = None
        self.docked = {}
        self.hash_watching = False
        self.results_filter = tk.StringVar()
        self.profile_var = tk.StringVar(value="Normal")
        self._load_state()
        seed_orch_scripts()


        conf = cfg.load()
        self.iface_var = tk.StringVar()
        self.cidr_var = tk.StringVar(value=conf.get("cidr", ""))

        self._build()
        self.after(100, self._poll)
        self.bind("<Control-k>", lambda e: self.open_palette())
        self._init_dnd()
        self.load_latest()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<F5>", lambda e: self.start())
        self.bind("<Control-l>", lambda e: self.clear_console())
        self.bind("<Control-r>", lambda e: self.open_results())
        self.bind("<Configure>", self._reposition_docked)

    # ------------------------------------------------------------------ ui
    def _build(self):
        top = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        top.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkButton(top, text="☰", width=44, height=34,
                      fg_color=ACCENT, hover_color="#7c3aed",
                      corner_radius=10,
                      command=self.toggle_drawer).pack(side="left", padx=(0, 10))
        ctk.CTkLabel(top, text="LAN RECON", text_color=ACCENT,
                     font=ctk.CTkFont("DejaVu Sans", 18, "bold")).pack(
            side="left", padx=(0, 16))

        ctk.CTkLabel(top, text="iface", text_color=MUTED).pack(side="left")
        ifaces = list_ifaces()
        self.iface_cb = ctk.CTkComboBox(top, values=ifaces, width=110,
                                        command=lambda v: self.iface_var.set(v))
        self.iface_cb.pack(side="left", padx=(4, 12))
        conf_iface = cfg.load().get("iface")
        if conf_iface in ifaces:
            self.iface_cb.set(conf_iface)
        else:
            fallback = default_iface()
            self.iface_cb.set(fallback if fallback in ifaces else ifaces[0])
        self.iface_var.set(self.iface_cb.get())

        ctk.CTkLabel(top, text="CIDR", text_color=MUTED).pack(side="left")
        ctk.CTkEntry(top, textvariable=self.cidr_var, width=160,
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=(4, 12))

        ctk.CTkOptionMenu(top, values=["Safe", "Normal", "Aggressive"],
                          variable=self.profile_var, width=110,
                          command=self.apply_profile,
                          fg_color=PANEL2, button_color=ACCENT,
                          button_hover_color=self.hover).pack(
            side="left", padx=4)

        self._accent_button(top, "Скан", self.start, 90).pack(
            side="left", padx=4)
        ctk.CTkButton(top, text="Стоп", width=80, fg_color=PANEL2,
                      hover_color=BORDER, command=self.stop).pack(
            side="left", padx=4)
        ctk.CTkButton(top, text="Логи", width=80, fg_color=PANEL2,
                      hover_color=BORDER, command=self.open_float_logs).pack(
            side="left", padx=4)
        ctk.CTkButton(top, text="Графики", width=80, fg_color=PANEL2,
                      hover_color=BORDER, command=self.open_charts).pack(
            side="left", padx=4)
        ctk.CTkButton(top, text="Ctrl+K", width=80, fg_color=PANEL2,
                      hover_color=BORDER, command=self.open_palette).pack(
            side="left", padx=4)

        body = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        body.pack(fill="both", expand=True, padx=14, pady=(0, 10))

        self.drawer = ctk.CTkScrollableFrame(body, width=250, fg_color=PANEL,
                                             corner_radius=14)
        self._fill_drawer()

        rail = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=14, width=64)
        rail.pack(side="left", fill="y", padx=(0, 10))
        for label, cmd in (("Скан", self.start),
                           ("Резул", self.open_results),
                           ("Граф", self.open_graph),
                           ("Логи", self.open_float_logs),
                           ("Рев.", self.open_reverse),
                           ("Web", self.open_web_panel),
                           ("Настр", self.open_settings)):
            ctk.CTkButton(rail, text=label, width=52, height=36,
                          fg_color=PANEL2, hover_color=BORDER,
                          command=cmd).pack(padx=6, pady=5)

        self.center = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=14)
        self.center.pack(side="left", fill="both", expand=True, padx=(0, 10))

        self.drop_zone = ctk.CTkFrame(self.center, fg_color=PANEL2,
                                      corner_radius=10, height=42)
        self.drop_zone.pack(fill="x", padx=10, pady=(10, 4))
        self.drop_label = ctk.CTkLabel(
            self.drop_zone,
            text="Перетащи бинарь сюда — статика + r2",
            text_color=MUTED)
        self.drop_label.pack(pady=8)

        ctk.CTkLabel(self.center, text="Терминал",
                     text_color=MUTED, anchor="w").pack(
            fill="x", padx=12, pady=(8, 2))
        self.console = ctk.CTkTextbox(self.center,
                                      font=ctk.CTkFont("DejaVu Sans Mono", 12),
                                      fg_color=PANEL2, border_width=0,
                                      corner_radius=10, wrap="word")
        self.console.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.console.configure(state="disabled")
        self._setup_tags(self.console)

        prompt = ctk.CTkFrame(self.center, fg_color=BG, corner_radius=0)
        prompt.pack(fill="x", padx=10, pady=(0, 10))
        ctk.CTkLabel(prompt, text="goida@lanrecon:~$", text_color=ACCENT2,
                     font=ctk.CTkFont("DejaVu Sans Mono", 12, "bold")).pack(
            side="left", padx=(2, 8))
        self.cmd_var = tk.StringVar()
        self.cmd_entry = ctk.CTkEntry(prompt, textvariable=self.cmd_var,
                                      fg_color=PANEL2, border_color=BORDER,
                                      font=ctk.CTkFont("DejaVu Sans Mono", 12))
        self.cmd_entry.pack(side="left", fill="x", expand=True, padx=4)
        self.cmd_entry.bind("<Return>", lambda e: self.run_console())
        self.cmd_entry.bind("<Up>", self._history_up)
        self.cmd_entry.bind("<Down>", self._history_down)
        self.cmd_entry.bind("<Tab>", self._complete)
        self._accent_button(prompt, "Выполнить", self.run_console, 100).pack(
            side="left", padx=4)

        self.right = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=14,
                                  width=460)
        self.right.pack(side="right", fill="y")
        bar = ctk.CTkFrame(self.right, fg_color=PANEL, corner_radius=0)
        bar.pack(fill="x", padx=8, pady=(8, 0))
        ctk.CTkLabel(bar, text="Вывод", text_color=MUTED).pack(side="left")
        ctk.CTkCheckBox(bar, text="важное", variable=self.important_only,
                        fg_color=self.accent, hover_color=self.hover,
                        text_color=MUTED, width=20).pack(side="right", padx=4)
        ctk.CTkButton(bar, text="Очистить", width=70, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.clear_logs).pack(side="right", padx=2)
        ctk.CTkButton(bar, text="↗", width=36, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.open_float_logs).pack(side="right", padx=2)
        self.tabs = ctk.CTkTabview(self.right, fg_color=PANEL,
                                   corner_radius=12)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=8)
        self.tabs.add("События")
        self.tabs.add("Логи")
        self.events = ctk.CTkTextbox(self.tabs.tab("События"),
                                     font=ctk.CTkFont("DejaVu Sans", 11),
                                     fg_color=PANEL2, border_width=0,
                                     corner_radius=8, wrap="word")
        self.events.pack(fill="both", expand=True)
        self.events.configure(state="disabled")
        self._setup_tags(self.events)
        self.log_text = ctk.CTkTextbox(self.tabs.tab("Логи"),
                                       font=ctk.CTkFont("DejaVu Sans Mono", 10),
                                       fg_color=PANEL2, border_width=0,
                                       corner_radius=8, wrap="none")
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")
        self._setup_tags(self.log_text)

        self.status = tk.StringVar(value="готов")
        status_bar = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        status_bar.pack(fill="x", padx=16, pady=(0, 8))
        ctk.CTkLabel(status_bar, textvariable=self.status,
                     text_color=MUTED, anchor="w").pack(side="left")
        self.progress = ctk.CTkProgressBar(status_bar, width=240,
                                           progress_color=ACCENT)
        self.progress.pack(side="right")
        self.progress.set(0)
        if os.geteuid() != 0:
            self.event("⚠ Не root: часть функций недоступна")

    def _fill_drawer(self):
        def section(title):
            ctk.CTkLabel(self.drawer, text=title, text_color=MUTED,
                         anchor="w").pack(fill="x", padx=8, pady=(10, 2))

        def add(label, cmd):
            ctk.CTkButton(self.drawer, text=label, fg_color=PANEL2,
                          hover_color=BORDER, corner_radius=8,
                          anchor="w", command=cmd).pack(
                fill="x", padx=6, pady=2)

        section("Скан")
        add("Запуск", self.start)
        add("Стоп", self.stop)
        add("Быстрый скан", self.fast_scan)
        add("Загрузить JSON", self.load_json)

        section("Анализ")
        add("Оркестратор", self.open_orchestrator_panel)
        add("Результаты", self.open_results)
        add("Отчёт", self.export_report)
        add("CVE", self.enrich_cves)
        add("Логи (справа)", self.open_float_logs)

        section("Экспорт")
        add("Сохранить JSON…", self.export_json)
        add("Открыть папку скана", self.open_results_dir)

        section("Сеть / Wi-Fi")
        add("Wi-Fi: check", lambda: self.fill_command("lanrecon wifi --check"))
        add("Wi-Fi: monitor ON",
            lambda: self.fill_command("lanrecon wifi --monitor --iface lan1"))
        add("Wi-Fi: monitor OFF",
            lambda: self.fill_command("lanrecon wifi --stop-monitor --iface lan1mon"))
        add("MITM: ARP план",
            lambda: self.fill_command("lanrecon mitm --arp --dry-run"))
        add("MITM: DNS план",
            lambda: self.fill_command("lanrecon mitm --dns --dry-run"))

        section("Reverse")
        add("Анализ файла…", self.reverse_file)
        add("r2 (дизасм + main)", lambda: self.reverse_mode("r2"))
        add("Ghidra (декомпиляция)", lambda: self.reverse_mode("ghidra"))

        section("Сервис (по узлу)")
        for label, action in (("Web", "web"), ("Nuclei", "nuclei"),
                              ("SMB", "smb"), ("SSH", "ssh"),
                              ("LDAP", "ldap"), ("RDP", "rdp"),
                              ("SNMP", "snmp"), ("TLS", "tls")):
            add(label, lambda a=action: self.run_service(a))

        section("Вид")
        add("Плагины", self.open_plugins)
        add("Тема", self.cycle_theme)
        add("Прозрачность", self.toggle_alpha)
        add("Очистить лог", self.clear_logs)

    # ------------------------------------------------------------- drawer
    def toggle_drawer(self):
        if not self.drawer_visible:
            self._drawer_x = -250
            self.drawer.place(x=-250, y=0, relheight=1)
            self.drawer.lift()
            self.drawer_visible = True
            self._slide(0)
        else:
            self.drawer_visible = False
            self._slide(-250, hide=True)

    def _slide(self, target, hide=False):
        if not self.drawer.winfo_exists():
            return
        step = 16 if target > self._drawer_x else -16
        nxt = self._drawer_x + step
        if (step > 0 and nxt > target) or (step < 0 and nxt < target):
            nxt = target
        self._drawer_x = nxt
        self.drawer.place(x=nxt, y=0, relheight=1)
        if nxt != target:
            self.after(12, lambda: self._slide(target, hide))
        elif hide:
            self.drawer.place_forget()

    # ------------------------------------------------------------- output
    def event(self, text):
        if not text:
            return
        self._insert(self.events, text)
        if self.float_events and self.float_events.winfo_exists():
            self._insert(self.float_events, text)

    def _log_raw(self, line):
        self._insert(self.log_text, line)
        if self.float_log and self.float_log.winfo_exists():
            self._insert(self.float_log, line)

    def _console_append(self, text):
        self._insert(self.console, text)

    @staticmethod
    def _setup_tags(widget):
        textbox = getattr(widget, "_textbox", None)
        if textbox is None:
            return
        textbox.tag_configure("err", foreground="#f87171")
        textbox.tag_configure("cve", foreground=GOLD)
        textbox.tag_configure("warn", foreground="#fbbf24")
        textbox.tag_configure("cmd", foreground=ACCENT2)
        textbox.tag_configure("ok", foreground="#34d399")

    @staticmethod
    def _insert(widget, text):
        widget.configure(state="normal")
        textbox = getattr(widget, "_textbox", None)
        tag = tag_for(text)
        if textbox is not None:
            if tag:
                textbox.insert("end", text + "\n", tag)
            else:
                textbox.insert("end", text + "\n")
            textbox.see("end")
        else:
            widget.insert("end", text + "\n")
            widget.see("end")
        widget.configure(state="disabled")

    def clear_logs(self):
        for widget in (self.events, self.log_text):
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.configure(state="disabled")

    # ------------------------------------------------------------- queue
    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "toast":
                    self.toast(payload)
                elif kind == "log":
                    self._log_raw(payload)
                    match = re.search(r"live hosts: (\d+)", payload)
                    if match:
                        self.scan_total = int(match.group(1))
                        self.scan_done = 0
                        self.scan_start = time.time()
                        self.progress.set(0)
                    elif re.search(r"scanning \d", payload):
                        self.scan_done += 1
                        if self.scan_total and self.scan_start:
                            self.progress.set(min(
                                1.0, self.scan_done / self.scan_total))
                            eta = ((time.time() - self.scan_start)
                                   / self.scan_done
                                   * (self.scan_total - self.scan_done))
                            self.status.set(
                                f"скан {self.scan_done}/{self.scan_total} • "
                                f"ETA {int(eta // 60)}м{int(eta % 60)}с")
                    if not self.important_only.get() or self.is_important(
                            payload):
                        self.event(self.humanize(payload))
                elif kind == "console":
                    self._console_append(payload)
                    self._log_raw(payload)
                elif kind == "done":
                    self._finished()
        except queue.Empty:
            pass
        self.after(100, self._poll)

    @staticmethod
    def humanize(line):
        low = line.lower()
        if "error" in low or "denied" in low:
            return "⛔ " + line
        if "warning" in low or "⚠" in line:
            return "⚠ " + line
        return line

    @staticmethod
    def is_important(line):
        low = line.lower()
        if "]" not in line:
            return True
        if "] debug" in low:
            return False
        if "] info" in low and not any(
                k in low for k in ("results.json", "report", "hosts:",
                                   "готово", "error", "warn", "cve")):
            return False
        return True

    def _finished(self):
        self.proc = None
        self.busy = False
        try:
            self.progress.stop()
            self.progress.set(0)
        except Exception:
            pass
        self.status.set(f"готов • хостов "
                        f"{len(self.results.get('hosts', []))}")
        if self.run_kind == "engine" and self.last_outdir:
            path = os.path.join(HERE, self.last_outdir, "results.json")
            if os.path.exists(path):
                try:
                    with open(path, encoding="utf-8") as f:
                        self.results = self._clean_hosts(json.load(f))
                    self.results_path = path
                    self.event(f"results.json: {path} "
                               f"(хостов {len(self.results.get('hosts', []))})")
                    if self.results.get("hosts"):
                        self.open_results()
                except Exception as exc:  # noqa: BLE001
                    self.event(f"JSON: {exc}")
        self.run_kind = None
        self.event("Готово.")
        if self.results.get("hosts"):
            self.toast(
                f"Скан завершён: {len(self.results['hosts'])} хостов",
                self.open_results)

    # ------------------------------------------------------------- runner
    def run_linear(self, cmd, note="", kind="linear"):
        if self.busy or self.proc:
            self.event("⚠ уже идёт процесс")
            return
        if note:
            self.event("— " + note)
        self._log_raw("$ " + " ".join(shlex.quote(c) for c in cmd))
        self.busy = True
        self.run_kind = kind
        if kind == "engine" and "--out" in cmd:
            try:
                self.last_outdir = cmd[cmd.index("--out") + 1]
            except Exception:  # noqa: BLE001
                pass
        self.status.set("работает...")
        try:
            self.progress.start()
        except Exception:
            pass
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, encoding="utf-8", errors="replace",
                start_new_session=True)
        except Exception as exc:  # noqa: BLE001
            self.event(f"ошибка: {exc}")
            self.busy = False
            self.proc = None
            return
        threading.Thread(target=self._reader, args=(self.proc,),
                         daemon=True).start()

    def _reader(self, proc):
        try:
            for line in proc.stdout:
                self.q.put(("log", line.rstrip("\n")))
        finally:
            proc.wait()
            self.q.put(("done", None))

    def _current_results(self):
        if self.results_path and os.path.exists(self.results_path):
            return self.results_path
        path = os.path.join(HERE, "ctk_input.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, ensure_ascii=False)
        return path

    @staticmethod
    def _clean_hosts(results):
        hosts = [h for h in results.get("hosts", []) if h.get("ip")]
        results["hosts"] = hosts
        return results

    def load_latest(self):
        best = None
        for pattern in ("recon_*", "recon_ctk_*"):
            for path in glob.glob(os.path.join(HERE, pattern,
                                               "results.json")):
                if best is None or os.path.getmtime(path) > os.path.getmtime(
                        best):
                    best = path
        if best:
            try:
                with open(best, encoding="utf-8") as f:
                    self.results = self._clean_hosts(json.load(f))
                self.results_path = best
                self.status.set(
                    f"готов • хостов {len(self.results.get('hosts', []))}")
                self.event(f"загружено последнее: {best}")
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------- actions
    def start(self):
        if self.busy:
            self.event("⚠ уже идёт процесс")
            return
        cidr = self.cidr_var.get().strip()
        if not cidr:
            messagebox.showwarning("CIDR", "Укажи подсеть")
            return
        outdir = f"recon_ctk_{int(time.time())}"
        self.last_outdir = outdir
        cmd = [sys.executable, ENGINE, "--iface", self.iface_var.get(),
               "--cidr", cidr, "--out", outdir]
        if self.opts["full"].get():
            cmd += ["--mode", "full"]
        if self.opts["vuln"].get():
            cmd += ["--vuln"]
        if self.opts["udp"].get():
            cmd += ["--udp"]
        if self.opts["sniff"].get():
            cmd += ["--sniff"]
        if self.opts["web"].get():
            cmd += ["--web"]
        if self.opts["nuclei"].get():
            cmd += ["--nuclei"]
        if self.opts["searchsploit"].get():
            cmd += ["--searchsploit"]
        if self.opts["geo"].get():
            cmd += ["--geo"]
        if self.opts["mitm"].get():
            cmd += ["--mitm", "--victim", self.victim_var.get(),
                    "--gateway", self.gw_var.get()]
        self.run_linear(cmd, "скан", kind="engine")

    def stop(self):
        if self.proc:
            try:
                os.killpg(os.getpgid(self.proc.pid), 15)
            except Exception:  # noqa: BLE001
                pass

    def fast_scan(self):
        self.run_linear([sys.executable, ENGINE, "--iface", self.iface_var.get(),
                         "--cidr", self.cidr_var.get(), "--mode", "fast"],
                        "быстрый скан")

    def load_json(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON", "*.json"), ("All", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                self.results = self._clean_hosts(json.load(f))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("JSON", str(exc))
            return
        self.results_path = path
        self.event(f"загружено: {path} (хостов {len(self.results.get('hosts', []))})")

    def export_report(self):
        path = self._current_results()
        out = os.path.join(HERE, "report_ctk")
        self.run_linear([sys.executable, REPORT, "--results", path,
                         "--out", out, "--format", "both"], "отчёт")

    def enrich_cves(self):
        path = self._current_results()
        out = os.path.join(HERE, "enriched_ctk.json")
        self.run_linear([sys.executable, ENRICH, "--results", path,
                         "--out", out], "CVE-обогащение")

    def export_json(self):
        if not self.results.get("hosts"):
            messagebox.showwarning("Экспорт", "Нет данных — сначала скан/JSON")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All", "*.*")],
            initialfile="results.json")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, ensure_ascii=False, indent=2)
        self.event(f"JSON сохранён: {path}")

    def open_results_dir(self):
        target = self.last_outdir or "."
        path = target if os.path.isabs(target) else os.path.join(HERE, target)
        if not os.path.isdir(path):
            messagebox.showinfo("Папка", "Папки ещё нет — сначала скан")
            return
        try:
            subprocess.Popen(["xdg-open", path])
        except Exception:  # noqa: BLE001
            self.event(path)

    def run_orchestrator(self, execute=False):
        path = self._current_results()
        cmd = [sys.executable, ORCH, "--from-results", path, "--plan"]
        self.run_linear(cmd, "оркестратор: план")

    def fill_command(self, command):
        self.cmd_var.set(command)
        self.cmd_entry.focus_set()
        self.event("команда вставлена в терминал — проверь и Enter")

    def _accent_button(self, parent, text, cmd, width=90):
        button = ctk.CTkButton(parent, text=text, width=width,
                               fg_color=self.accent,
                               hover_color=self.hover, command=cmd)
        self.themed_buttons.append(button)
        return button

    def cycle_theme(self):
        self.theme_idx = (self.theme_idx + 1) % len(THEMES)
        self.accent, self.hover = THEMES[self.theme_idx]
        for button in self.themed_buttons:
            try:
                button.configure(fg_color=self.accent,
                                 hover_color=self.hover)
            except Exception:  # noqa: BLE001
                pass
        self.event(f"тема: {self.accent}")

    def _init_dnd(self):
        try:
            from tkinterdnd2 import TkinterDnD, DND_FILES
            TkinterDnD._require(self)
            self.dnd_ok = True
        except Exception:  # noqa: BLE001
            self.dnd_ok = False
            return
        targets = [self, self.center, self.drop_zone, self.drop_label]
        textbox = getattr(self.console, "_textbox", None)
        if textbox is not None:
            targets.append(textbox)
        for widget in targets:
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self._on_drop)
            except Exception:  # noqa: BLE001
                pass

    def _on_drop(self, event):
        try:
            items = self.tk.splitlist(event.data)
        except Exception:  # noqa: BLE001
            items = [event.data]
        for path in items:
            path = str(path).strip("{}")
            if os.path.isfile(path):
                self.analyze_dropped(path)
                return

    def analyze_dropped(self, path):
        self.event(f"drop: {os.path.basename(path)}")
        self.run_linear([sys.executable, REVENG, "--file", path,
                         "--mode", "deep"],
                        "reveng deep: " + os.path.basename(path))

    def reverse_mode(self, mode):
        path = filedialog.askopenfilename(title=f"Файл для {mode}")
        if not path:
            return
        self.run_linear([sys.executable, REVENG, "--file", path,
                         "--mode", mode],
                        f"reveng {mode}: " + os.path.basename(path))

    def run_service(self, action):
        for host in self.results.get("hosts", []):
            self.run_service_for(host, action)
            return
        self.event("нет данных — сначала скан/JSON")

    def run_service_for(self, host, action):
        cmd = [sys.executable, SERVICE, "--action", action,
               "--host", host.get("ip", "")]
        port = None
        for p in host.get("ports", []):
            port = p.get("port")
            break
        if port:
            cmd += ["--port", str(port)]
        self.run_linear(cmd, f"сервис {action} → {host.get('ip')}")

    def toggle_alpha(self):
        self._alpha_on = not self._alpha_on
        try:
            self.attributes("-alpha", 0.97 if self._alpha_on else 1.0)
        except tk.TclError:
            pass
        self.event("прозрачность: " + ("вкл" if self._alpha_on else "выкл"))

    # ------------------------------------------------------------- console
    def expand_alias(self, text):
        parts = text.split()
        if parts and parts[0] in ALIASES:
            return " ".join([ALIASES[parts[0]]] + parts[1:])
        return text

    def _history_up(self, event=None):
        if not self.history:
            return "break"
        if self.history_idx > 0:
            self.history_idx -= 1
        self.cmd_var.set(self.history[self.history_idx])
        self.cmd_entry.icursor("end")
        return "break"

    def _history_down(self, event=None):
        if not self.history:
            return "break"
        if self.history_idx < len(self.history) - 1:
            self.history_idx += 1
            self.cmd_var.set(self.history[self.history_idx])
        else:
            self.history_idx = len(self.history)
            self.cmd_var.set("")
        self.cmd_entry.icursor("end")
        return "break"

    def _complete(self, event=None):
        text = self.cmd_var.get()
        if not text:
            return "break"
        parts = text.split(" ")
        prefix = parts[-1]
        if "/" in prefix or prefix.startswith(".") or len(parts) > 1:
            base = os.path.dirname(prefix) or "."
            frag = os.path.basename(prefix)
            try:
                names = os.listdir(base)
            except OSError:
                return "break"
            matches = sorted(n for n in names if n.startswith(frag))
            if not matches:
                return "break"
            if len(matches) == 1:
                completion = matches[0]
                if os.path.isdir(os.path.join(base, completion)):
                    completion += "/"
                self.cmd_var.set(text[:-len(prefix)] + (
                    os.path.join(base, completion) if base != "." else completion))
            else:
                common = os.path.commonprefix(matches)
                if len(common) > len(frag):
                    self.cmd_var.set(text[:-len(prefix)] + (
                        os.path.join(base, common) if base != "." else common))
                else:
                    self._console_append("  " + "  ".join(matches[:20]))
            self.cmd_entry.icursor("end")
            return "break"

        choices = sorted(set(ALIASES) | {"lanrecon", "python3", "ls", "cd",
                                         "pwd", "cat", "nmap"})
        matches = [c for c in choices if c.startswith(prefix)]
        if not matches:
            return "break"
        common = os.path.commonprefix(matches)
        if common and len(common) > len(prefix):
            self.cmd_var.set(text[:-len(prefix)] + common)
        elif len(matches) == 1:
            self.cmd_var.set(text[:-len(prefix)] + matches[0])
        else:
            self._console_append("  " + "  ".join(matches[:20]))
        return "break"

    def run_console(self):
        raw = self.cmd_var.get().strip()
        if not raw:
            return
        self.cmd_var.set("")
        command = self.expand_alias(raw)
        if not self.history or self.history[-1] != raw:
            self.history.append(raw)
            if len(self.history) > 300:
                self.history.pop(0)
        self.history_idx = len(self.history)
        self._console_append(f"$ {raw}")
        self._log_raw(f"$ {raw}")
        if command != raw:
            self._console_append(f"  → {command}")
            self._log_raw(f"  → {command}")

        def worker():
            try:
                proc = subprocess.Popen(command, shell=True,
                                        stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True,
                                        bufsize=1, encoding="utf-8",
                                        errors="replace", cwd=HERE)
                for line in proc.stdout:
                    self.q.put(("console", line.rstrip("\n")))
                proc.wait()
                self.q.put(("console", f"[exit {proc.returncode}]"))
            except Exception as exc:  # noqa: BLE001
                self.q.put(("console", f"[error] {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------- windows
    def open_float_logs(self):
        if self.float_win and self.float_win.winfo_exists():
            self.float_win.lift()
            return
        win = ctk.CTkToplevel(self)
        win.title("События / Логи")
        win.configure(fg_color=BG)
        self._place_right(win)
        pin_bar = ctk.CTkFrame(win, fg_color=BG, corner_radius=0)
        pin_bar.pack(fill="x", padx=8, pady=(8, 0))
        ctk.CTkButton(pin_bar, text="\U0001F4CC", width=36,
                      fg_color=PANEL2, hover_color=BORDER,
                      command=lambda: self.toggle_dock(win)).pack(
            side="right")
        tabs = ctk.CTkTabview(win, fg_color=PANEL)
        tabs.pack(fill="both", expand=True, padx=8, pady=8)
        tabs.add("События")
        tabs.add("Логи")
        self.float_events = ctk.CTkTextbox(tabs.tab("События"),
                                           font=ctk.CTkFont("DejaVu Sans", 11),
                                           fg_color=PANEL2, border_width=0)
        self.float_events.pack(fill="both", expand=True)
        self.float_events.configure(state="disabled")
        self._setup_tags(self.float_events)
        self.float_log = ctk.CTkTextbox(tabs.tab("Логи"),
                                        font=ctk.CTkFont("DejaVu Sans Mono", 10),
                                        fg_color=PANEL2, border_width=0)
        self.float_log.pack(fill="both", expand=True)
        self.float_log.configure(state="disabled")
        self._setup_tags(self.float_log)
        for widget, source in ((self.float_events, self.events),
                               (self.float_log, self.log_text)):
            widget.configure(state="normal")
            widget.insert("end", source.get("1.0", "end"))
            widget.configure(state="disabled")
        self.float_win = win

    def _place_right(self, win, width=520):
        try:
            height = max(420, self.winfo_height())
            x = self.winfo_rootx() + self.winfo_width() + 8
            y = self.winfo_rooty()
            win.geometry(f"{width}x{height}+{x}+{y}")
        except tk.TclError:
            pass

    def _reposition_docked(self, event=None):
        for win, width in list(self.docked.items()):
            if win.winfo_exists():
                self._place_right(win, width)

    def toggle_dock(self, win, width=520):
        if win in self.docked:
            self.docked.pop(win, None)
            self.event("откреплено")
        else:
            self.docked[win] = width
            self._place_right(win, width)
            self.event("прикреплено справа")

    def open_palette(self):
        win = ctk.CTkToplevel(self)
        win.title("Палитра (Ctrl+K)")
        win.geometry("560x460")
        win.configure(fg_color=BG)
        var = tk.StringVar()
        entry = ctk.CTkEntry(win, textvariable=var, fg_color=PANEL2,
                             border_color=BORDER)
        entry.pack(fill="x", padx=10, pady=10)
        frame = ctk.CTkScrollableFrame(win, fg_color=PANEL, corner_radius=10)
        frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        actions = [
            ("Скан", self.start), ("Стоп", self.stop),
            ("Быстрый скан", self.fast_scan),
            ("Загрузить JSON", self.load_json),
            ("Оркестратор", self.open_orchestrator_panel),
            ("Отчёт", self.export_report), ("CVE", self.enrich_cves),
            ("Логи (справа)", self.open_float_logs),
            ("Прозрачность", self.toggle_alpha),
            ("Очистить лог", self.clear_logs),
        ]

        label_to_action = dict(actions)

        def execute(label, action):
            if label not in self.palette_history:
                self.palette_history.append(label)
            self.palette_history = self.palette_history[-8:]
            win.destroy()
            action()

        def rebuild(*_):
            for child in frame.winfo_children():
                child.destroy()
            query = var.get().lower()

            def matches(label):
                return not query or query in label.lower()

            recent = [h for h in reversed(self.palette_history)
                      if h in label_to_action and matches(h)]
            base = [(l, a) for l, a in actions
                    if matches(l) and l not in recent]
            ordered = [(h, label_to_action[h]) for h in recent] + base
            for label, action in ordered:
                mark = "⏱ " if label in recent else ""
                ctk.CTkButton(frame, text=mark + label, fg_color=PANEL2,
                              hover_color=BORDER, anchor="w",
                              command=lambda l=label, a=action: execute(
                                  l, a)).pack(fill="x", padx=6, pady=2)

        var.trace_add("write", rebuild)
        rebuild()
        entry.focus_set()

    def open_plugins(self):
        win = ctk.CTkToplevel(self)
        win.title("Плагины / флаги")
        win.geometry("460x640")
        win.configure(fg_color=BG)
        labels = [
            ("full", "Полный скан (-p-)"),
            ("vuln", "vuln-скрипты (CVE)"),
            ("udp", "UDP top-50"),
            ("sniff", "Сниффинг (tcpdump)"),
            ("web", "Web (httpx)"),
            ("nuclei", "Nuclei"),
            ("searchsploit", "searchsploit"),
            ("mitm", "MITM / ARP-poison"),
            ("geo", "GeoIP / ASN"),
        ]
        for key, label in labels:
            ctk.CTkCheckBox(win, text=label, variable=self.opts[key],
                            fg_color=self.accent, hover_color=self.hover,
                            text_color=FG).pack(anchor="w", padx=16, pady=4)
        ctk.CTkLabel(win, text="MITM: victim / gateway",
                     text_color=MUTED).pack(anchor="w", padx=16, pady=(12, 2))
        ctk.CTkEntry(win, textvariable=self.victim_var,
                     placeholder_text="victim", fg_color=PANEL2,
                     border_color=BORDER).pack(fill="x", padx=16, pady=2)
        ctk.CTkEntry(win, textvariable=self.gw_var,
                     placeholder_text="gateway", fg_color=PANEL2,
                     border_color=BORDER).pack(fill="x", padx=16, pady=2)
        ctk.CTkButton(win, text="Закрыть", fg_color=self.accent,
                      hover_color=self.hover,
                      command=win.destroy).pack(pady=14)

    def open_orchestrator_panel(self):
        win = ctk.CTkToplevel(self)
        win.title("Оркестратор — автоматизация")
        win.geometry("640x620")
        win.configure(fg_color=BG)
        tabs = ctk.CTkTabview(win, fg_color=PANEL, corner_radius=12)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        tabs.add("Вручную")
        tabs.add("Пресеты")
        tabs.add("Скрипты")

        def selected():
            return ",".join(k for k, v in self.orch_opts.items() if v.get())

        def run(mode, chain=None, close=True):
            chain = chain or selected()
            if not chain:
                messagebox.showwarning("Оркестратор",
                                       "Выбери хотя бы одну задачу")
                return
            path = self._current_results()
            cmd = [sys.executable, ORCH, "--from-results", path,
                   "--chain", chain, f"--{mode}"]
            if mode == "run":
                cmd += ["--db", os.path.join(HERE, "findings.db")]
            if close:
                win.destroy()
            self.run_linear(cmd, f"оркестратор: {mode} ({chain})")

        manual = tabs.tab("Вручную")
        ctk.CTkLabel(manual, text="Галочки — что запускать последовательно:",
                     text_color=MUTED).pack(anchor="w", padx=14, pady=(12, 4))
        for key in ("web", "nuclei", "smb", "ssh", "ldap", "rdp",
                    "snmp", "tls"):
            ctk.CTkCheckBox(manual, text=key, variable=self.orch_opts[key],
                            fg_color=self.accent, hover_color=self.hover,
                            text_color=FG).pack(anchor="w", padx=16, pady=3)
        row = ctk.CTkFrame(manual, fg_color=PANEL)
        row.pack(pady=12)
        ctk.CTkButton(row, text="План", width=90, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: run("plan")).pack(side="left", padx=4)
        ctk.CTkButton(row, text="Dry-run", width=90, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: run("dry-run")).pack(side="left", padx=4)
        ctk.CTkButton(row, text="Запуск", width=90, fg_color=self.accent,
                      hover_color=self.hover,
                      command=lambda: run("run")).pack(side="left", padx=4)

        presets_tab = tabs.tab("Пресеты")
        top_row = ctk.CTkFrame(presets_tab, fg_color=PANEL)
        top_row.pack(fill="x", padx=10, pady=(10, 4))
        ctk.CTkLabel(top_row, text="Готовые цепочки:",
                     text_color=MUTED).pack(side="left")
        ctk.CTkButton(top_row, text="Сгенерировать по сети", width=170,
                      fg_color=self.accent, hover_color=self.hover,
                      command=lambda: (self.auto_preset(),
                                       refresh_presets())).pack(side="right")
        presets_frame = ctk.CTkScrollableFrame(presets_tab, fg_color=PANEL,
                                               corner_radius=0)
        presets_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        def refresh_presets():
            for child in presets_frame.winfo_children():
                child.destroy()
            for preset in load_orch_scripts().get("presets", []):
                chain = preset.get("chain", [])
                ctk.CTkButton(
                    presets_frame, text=preset.get("name", "?"),
                    fg_color=PANEL2, hover_color=BORDER, anchor="w",
                    command=lambda c=chain: run("plan", c)).pack(
                    fill="x", padx=4, pady=3)

        refresh_presets()

        editor = tabs.tab("Скрипты")
        ctk.CTkLabel(editor, text="Свои скрипты (имя, цепочка через запятую):",
                     text_color=MUTED).pack(anchor="w", padx=14, pady=(12, 4))
        name_var = tk.StringVar()
        chain_var = tk.StringVar()
        ctk.CTkEntry(editor, textvariable=name_var,
                     placeholder_text="имя скрипта", fg_color=PANEL2,
                     border_color=BORDER).pack(fill="x", padx=14, pady=2)
        ctk.CTkEntry(editor, textvariable=chain_var,
                     placeholder_text="web,nuclei,smb", fg_color=PANEL2,
                     border_color=BORDER).pack(fill="x", padx=14, pady=2)
        listbox = tk.Listbox(editor, bg=PANEL2, fg=FG,
                             activestyle="none", height=8,
                             exportselection=False)
        listbox.pack(fill="both", expand=True, padx=14, pady=6)

        def refresh_list():
            listbox.delete(0, "end")
            for item in load_orch_scripts().get("scripts", []):
                listbox.insert("end", f"{item['name']} → "
                                      f"{','.join(item.get('chain', []))}")

        def load_selected(_=None):
            sel = listbox.curselection()
            data = load_orch_scripts()
            if sel and sel[0] < len(data.get("scripts", [])):
                item = data["scripts"][sel[0]]
                name_var.set(item["name"])
                chain_var.set(",".join(item.get("chain", [])))

        def save_script():
            name = name_var.get().strip()
            chain = [c.strip() for c in chain_var.get().split(",")
                     if c.strip()]
            if not name or not chain:
                messagebox.showwarning("Скрипт", "нужны имя и цепочка")
                return
            data = load_orch_scripts()
            for item in data.get("scripts", []):
                if item["name"] == name:
                    item["chain"] = chain
                    break
            else:
                data.setdefault("scripts", []).append(
                    {"name": name, "chain": chain})
            save_orch_scripts(data)
            refresh_list()
            self.event(f"скрипт сохранён: {name}")

        def delete_script():
            sel = listbox.curselection()
            data = load_orch_scripts()
            if sel and sel[0] < len(data.get("scripts", [])):
                data["scripts"].pop(sel[0])
                save_orch_scripts(data)
                refresh_list()

        def run_selected(_=None):
            sel = listbox.curselection()
            data = load_orch_scripts()
            if sel and sel[0] < len(data.get("scripts", [])):
                chain = data["scripts"][sel[0]].get("chain", [])
                run("dry-run", ",".join(chain), close=False)

        row2 = ctk.CTkFrame(editor, fg_color=PANEL)
        row2.pack(fill="x", padx=14, pady=6)
        ctk.CTkButton(row2, text="Сохранить", width=90,
                      fg_color=self.accent, hover_color=self.hover,
                      command=save_script).pack(side="left", padx=3)
        ctk.CTkButton(row2, text="Удалить", width=80, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=delete_script).pack(side="left", padx=3)
        ctk.CTkButton(row2, text="Запуск", width=80, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=run_selected).pack(side="left", padx=3)
        listbox.bind("<Double-Button-1>", load_selected)
        refresh_list()

    def open_results(self):
        win = ctk.CTkToplevel(self)
        win.title("Результаты")
        win.geometry("800x620")
        win.configure(fg_color=BG)

        top = ctk.CTkFrame(win, fg_color=BG, corner_radius=0)
        top.pack(fill="x", padx=10, pady=(10, 4))
        ctk.CTkEntry(top, textvariable=self.results_filter,
                     placeholder_text="фильтр (ip/вендор/метка)",
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", fill="x", expand=True, padx=(0, 6))
        ctk.CTkButton(top, text="Сравнить", width=90, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.compare_with_prev).pack(side="right", padx=2)
        ctk.CTkButton(top, text="Бандл", width=70, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.export_bundle).pack(side="right", padx=2)
        ctk.CTkButton(top, text="\U0001F4CC", width=36, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: self.toggle_dock(win)).pack(
            side="right", padx=2)

        frame = ctk.CTkScrollableFrame(win, fg_color=PANEL, corner_radius=12)
        frame.pack(fill="both", expand=True, padx=10, pady=10)

        def rebuild(*_):
            for child in frame.winfo_children():
                child.destroy()
            query = self.results_filter.get().strip().lower()
            hosts = [h for h in self.results.get("hosts", [])
                     if not query or query in " ".join(
                         str(h.get(k, "")) for k in
                         ("ip", "vendor", "label", "hostname")).lower()]
            if not hosts:
                ctk.CTkLabel(frame, text="нет данных — запусти скан/JSON",
                             text_color=MUTED).pack(pady=20)
                return
            for host in hosts:
                title = host.get("ip", "?")
                if host.get("vendor"):
                    title += "  " + host["vendor"]
                if host.get("label"):
                    title += "  ★ " + host["label"]
                ctk.CTkButton(frame, text=title, fg_color=PANEL2,
                              hover_color=BORDER, anchor="w",
                              command=lambda h=host: self.open_host_card(h)
                              ).pack(fill="x", padx=8, pady=(8, 0))
                ports = ", ".join(
                    f"{p.get('port')}/{p.get('proto')} {p.get('name', '')}".strip()
                    for p in host.get("ports", []))
                ctk.CTkLabel(frame, text=ports or "нет открытых портов",
                             text_color=MUTED, anchor="w",
                             font=ctk.CTkFont("DejaVu Sans Mono", 10)).pack(
                    fill="x", padx=20, pady=(0, 2))
                for action in sa.applicable(host):
                    ctk.CTkButton(
                        frame, text=action, width=46, height=22,
                        fg_color=PANEL2, hover_color=BORDER,
                        font=ctk.CTkFont("DejaVu Sans", 10),
                        command=lambda a=action, h=host:
                            self.run_service_for(h, a)).pack(
                        side="left", padx=2, pady=(0, 4))

        self.results_filter.trace_add("write", rebuild)
        rebuild()

    def apply_profile(self, name):
        presets = {
            "Safe": {},
            "Normal": {"web": True},
            "Aggressive": {"full": True, "vuln": True, "udp": True,
                           "web": True, "nuclei": True,
                           "searchsploit": True},
        }
        flags = presets.get(name, {})
        for key, var in self.opts.items():
            var.set(bool(flags.get(key, False)))
        self.event(f"профиль: {name}")

    def auto_preset(self):
        all_ports = set()
        for host in self.results.get("hosts", []):
            for port in host.get("ports", []):
                all_ports.add(str(port.get("port")))
        mapping = [
            ({"80", "443", "3000", "8008", "8080", "8443"}, "web"),
            ({"443", "8443"}, "tls"),
            ({"445", "139"}, "smb"),
            ({"22"}, "ssh"),
            ({"389", "636"}, "ldap"),
            ({"3389"}, "rdp"),
            ({"161"}, "snmp"),
        ]
        chain = []
        for ports, action in mapping:
            if all_ports & ports and action not in chain:
                chain.append(action)
        if "web" in chain and "nuclei" not in chain:
            chain.insert(chain.index("web") + 1, "nuclei")
        if not chain:
            self.toast("нечего автоматизировать — сначала скан")
            return
        data = load_orch_scripts()
        name = f"Авто-сеть {time.strftime('%d.%m %H:%M')}"
        data.setdefault("presets", []).append({"name": name, "chain": chain})
        save_orch_scripts(data)
        self.event(f"пресет: {name} → {chain}")
        self.toast(f"Пресет создан: {name}")

    def open_settings(self):
        win = ctk.CTkToplevel(self)
        win.title("Настройки")
        win.geometry("420x340")
        win.configure(fg_color=BG)
        for label, cmd in (("Плагины / флаги", self.open_plugins),
                           ("Сменить тему", self.cycle_theme),
                           ("Прозрачность", self.toggle_alpha),
                           ("Тулзы (check)", lambda: self.run_linear(
                               [sys.executable,
                                os.path.join(HERE, "deps.py"), "--list"],
                               "тулзы")),
                           ("Экспорт JSON", self.export_json),
                           ("Бандл (zip)", self.export_bundle),
                           ("Бандл → папку", self.export_bundle_to_dir),
                           ("Бандл → облако", self.export_bundle_cloud)):
            ctk.CTkButton(win, text=label, fg_color=PANEL2,
                          hover_color=BORDER, anchor="w",
                          command=cmd).pack(fill="x", padx=16, pady=6)

    def open_reverse(self):
        path = filedialog.askopenfilename(title="Файл для reverse")
        if path:
            self.analyze_dropped(path)

    def open_graph(self):
        win = ctk.CTkToplevel(self)
        win.title("Граф сети")
        win.geometry("980x680")
        win.configure(fg_color=BG)
        pin_bar = ctk.CTkFrame(win, fg_color=BG, corner_radius=0)
        pin_bar.pack(fill="x", padx=10, pady=(10, 0))
        ctk.CTkButton(pin_bar, text="\U0001F4CC", width=36,
                      fg_color=PANEL2, hover_color=BORDER,
                      command=lambda: self.toggle_dock(win)).pack(
            side="right")
        GraphCanvas(win, self.results.get("hosts", []),
                    on_click=self.open_host_card,
                    width=960, height=640).pack(
            fill="both", expand=True, padx=10, pady=10)

    def open_host_card(self, host):
        win = ctk.CTkToplevel(self)
        win.title(f"Хост {host.get('ip')}")
        win.geometry("520x440")
        win.configure(fg_color=BG)
        for label, key in (("IP", "ip"), ("MAC", "mac"), ("Вендор", "vendor"),
                           ("Имя", "hostname"), ("Метка", "label")):
            value = host.get(key)
            if value:
                ctk.CTkLabel(win, text=f"{label}: {value}", text_color=FG,
                             anchor="w").pack(fill="x", padx=12, pady=2)
        geo = host.get("geo") or {}
        if geo.get("country"):
            ctk.CTkLabel(win, text=f"geo: {geo.get('country')} "
                                   f"{geo.get('city', '')}",
                         text_color=MUTED).pack(anchor="w", padx=12)
        for cve in host.get("cves", []):
            ctk.CTkLabel(win, text=f"CVE {cve.get('id')} "
                                   f"[{cve.get('severity')}]",
                         text_color=GOLD).pack(anchor="w", padx=12)
        ctk.CTkLabel(win, text="Порты:", text_color=MUTED).pack(
            anchor="w", padx=12, pady=(8, 2))
        for port in host.get("ports", []):
            svc = " ".join(str(x) for x in (port.get("port"),
                                            port.get("proto"),
                                            port.get("name")) if x)
            ctk.CTkLabel(win, text=svc, text_color=FG).pack(
                anchor="w", padx=18)

    def compare_with_prev(self):
        try:
            import findings_db
        except Exception:  # noqa: BLE001
            return
        try:
            conn = findings_db.connect(os.path.join(HERE, "findings.db"))
            delta = findings_db.diff(conn, self.results)
            conn.close()
        except Exception as exc:  # noqa: BLE001
            self.event(f"diff: {exc}")
            return
        if not any(delta.values()):
            self.toast("Изменений нет")
            return
        message = (f"+{len(delta['added_hosts'])} хостов, "
                   f"+{len(delta['added_ports'])} портов, "
                   f"-{len(delta['removed_hosts'])} хостов, "
                   f"-{len(delta['removed_ports'])} портов")
        self.event("diff: " + message)
        self.toast(message)

    def _write_bundle(self, path):
        try:
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as bundle:
                bundle.writestr("results.json",
                                json.dumps(self.results, ensure_ascii=False,
                                           indent=2))
                bundle.writestr("logs.txt", self.log_text.get("1.0", "end"))
                bundle.writestr("events.txt", self.events.get("1.0", "end"))
                try:
                    import report as report_mod
                    bundle.writestr("report.md",
                                    report_mod.build_markdown(self.results))
                    bundle.writestr("report.html",
                                    report_mod.build_html(self.results))
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception as exc:  # noqa: BLE001
            self.event(f"бандл: {exc}")
            return False

    def export_bundle(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".zip", filetypes=[("ZIP", "*.zip")])
        if not path:
            return
        if self._write_bundle(path):
            self.toast(f"Бандл: {os.path.basename(path)}")

    def export_bundle_to_dir(self):
        folder = filedialog.askdirectory(title="Папка для бандла")
        if not folder:
            return
        path = os.path.join(folder,
                            f"lanrecon_bundle_{int(time.time())}.zip")
        if self._write_bundle(path):
            self.toast(f"Бандл: {path}")

    def export_bundle_cloud(self):
        path = os.path.join(HERE, f"bundle_{int(time.time())}.zip")
        if not self._write_bundle(path):
            return
        conf = cfg.load()
        remote = conf.get("cloud_remote")
        if not remote:
            self.toast("укажи cloud_remote в lanrecon.conf.json (rclone)")
            return
        if not shutil.which("rclone"):
            self.toast("rclone не установлен")
            return
        self.run_linear(["rclone", "copy", path, remote],
                        "бандл → облако")

    def toast(self, message, command=None):
        win = ctk.CTkToplevel(self)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(fg_color=PANEL2)
        ctk.CTkLabel(win, text=message, text_color=FG).pack(
            side="left", padx=10, pady=8)
        if command:
            ctk.CTkButton(win, text="Открыть", width=70,
                          command=lambda: (win.destroy(), command())).pack(
                side="left", padx=6, pady=6)
        win.update_idletasks()
        x = self.winfo_rootx() + self.winfo_width() - win.winfo_width() - 20
        y = (self.winfo_rooty() + self.winfo_height()
             - win.winfo_height() - 20)
        win.geometry(f"+{max(0, x)}+{max(0, y)}")
        win.after(4000, win.destroy)

    def _load_state(self):
        try:
            with open(UI_STATE, encoding="utf-8") as f:
                state = json.load(f)
            if state.get("geometry"):
                self.geometry(state["geometry"])
            self.theme_idx = int(state.get("theme", 0))
            self.accent, self.hover = THEMES[
                self.theme_idx % len(THEMES)]
        except Exception:  # noqa: BLE001
            pass

    def _on_close(self):
        try:
            with open(UI_STATE, "w", encoding="utf-8") as f:
                json.dump({"geometry": self.geometry(),
                           "theme": self.theme_idx}, f)
        except Exception:  # noqa: BLE001
            pass
        self.destroy()

    def _web_targets(self):
        urls = []
        for host in self.results.get("hosts", []):
            for port in host.get("ports", []):
                name = (port.get("name") or "").lower()
                if name in ("http", "https") or str(port.get("port")) in (
                        "80", "443", "8080", "8443"):
                    scheme = "https" if (name == "https" or str(
                        port.get("port")) in ("443", "8443")) else "http"
                    urls.append(
                        f"{scheme}://{host.get('ip')}:{port.get('port')}")
        return urls

    def start_hashwatch(self, potfile):
        if self.hash_watching:
            self.toast("мониторинг уже идёт")
            return
        if not potfile.strip():
            self.toast("укажи путь к potfile")
            return
        self.hash_watching = True
        self.event(f"hashwatch: {potfile}")

        def worker():
            import webatk
            try:
                for line in webatk.hashwatch(potfile, poll=5):
                    if not self.hash_watching:
                        break
                    self.q.put(("log", "CRACKED: " + line))
                    self.q.put(("toast", "CRACKED: " + line.split(":")[0]))
            except Exception as exc:  # noqa: BLE001
                self.q.put(("log", f"hashwatch: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def stop_hashwatch(self):
        self.hash_watching = False
        self.event("hashwatch остановлен")

    def open_web_panel(self):
        win = ctk.CTkToplevel(self)
        win.title("Web / OSINT / хэши")
        win.geometry("760x660")
        win.configure(fg_color=BG)
        tabs = ctk.CTkTabview(win, fg_color=PANEL, corner_radius=12)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        for name in ("Фаззинг", "Nuclei", "Recon", "IOC", "Responder",
                     "Hashcat", "План"):
            tabs.add(name)

        def run(cmd, note):
            self.run_linear(cmd, note)

        urls = self._web_targets()
        url_var = tk.StringVar(value=urls[0] if urls else "")
        wl_var = tk.StringVar()
        ext_var = tk.StringVar(value="php,html")
        st_var = tk.StringVar(value="200,204,301,302,403")
        rate_var = tk.StringVar(value="50")
        tool_var = tk.StringVar(value="ffuf")

        # ---- fuzz ----
        fz = tabs.tab("Фаззинг")
        if urls:
            ctk.CTkOptionMenu(fz, values=urls, variable=url_var,
                              fg_color=PANEL2, button_color=self.accent,
                              button_hover_color=self.hover).pack(
                fill="x", padx=14, pady=8)
        else:
            ctk.CTkEntry(fz, textvariable=url_var,
                         placeholder_text="http://ip:port").pack(
                fill="x", padx=14, pady=8)
        row = ctk.CTkFrame(fz, fg_color=PANEL)
        row.pack(fill="x", padx=14, pady=2)
        ctk.CTkEntry(row, textvariable=wl_var, width=380,
                     placeholder_text="/usr/share/wordlists/dirb/common.txt",
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=(0, 6))
        ctk.CTkButton(row, text="…", width=36, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: wl_var.set(
                          filedialog.askopenfilename(title="Вордлист")
                          or wl_var.get())).pack(side="left")
        row2 = ctk.CTkFrame(fz, fg_color=PANEL)
        row2.pack(fill="x", padx=14, pady=4)
        ctk.CTkSegmentedButton(row2, values=["ffuf", "gobuster"],
                               variable=tool_var, fg_color=PANEL2,
                               selected_color=self.accent,
                               selected_hover_color=self.hover).pack(
            side="left")
        ctk.CTkEntry(row2, textvariable=ext_var, width=110,
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=6)
        ctk.CTkEntry(row2, textvariable=st_var, width=160,
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=6)
        ctk.CTkEntry(row2, textvariable=rate_var, width=60,
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=6)
        ctk.CTkButton(fz, text="Запустить фаззинг", fg_color=self.accent,
                      hover_color=self.hover,
                      command=lambda: run(
                          [sys.executable, WEBATK, "fuzz", "--url",
                           url_var.get(), "--wordlist", wl_var.get(),
                           "--tool", tool_var.get(), "--ext", ext_var.get(),
                           "--status", st_var.get(), "--rate",
                           rate_var.get(), "--run"], "web-фаззинг")).pack(
            pady=8)

        # ---- nuclei ----
        nuc = tabs.tab("Nuclei")
        sev_vars = {name: tk.BooleanVar(value=(name in ("high", "critical")))
                    for name in ("low", "medium", "high", "critical")}
        row3 = ctk.CTkFrame(nuc, fg_color=PANEL)
        row3.pack(fill="x", padx=14, pady=8)
        for label, var in sev_vars.items():
            ctk.CTkCheckBox(row3, text=label, variable=var,
                            fg_color=self.accent,
                            hover_color=self.hover).pack(
                side="left", padx=4)
        tags_var = tk.StringVar()
        nrate_var = tk.StringVar(value="50")
        row4 = ctk.CTkFrame(nuc, fg_color=PANEL)
        row4.pack(fill="x", padx=14, pady=2)
        ctk.CTkEntry(row4, textvariable=tags_var, width=220,
                     placeholder_text="tags (например cve)",
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=(0, 6))
        ctk.CTkEntry(row4, textvariable=nrate_var, width=70,
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=6)

        def nuclei_scan():
            targets = self._web_targets()
            if not targets:
                self.toast("нет web-хостов в результатах")
                return
            sev = ",".join(s for s, v in sev_vars.items() if v.get())
            cmd = [sys.executable, WEBATK, "nuclei", "--targets",
                   ",".join(targets), "--severity", sev, "--rate",
                   nrate_var.get(), "--run"]
            if tags_var.get().strip():
                cmd += ["--tags", tags_var.get().strip()]
            run(cmd, "nuclei")

        ctk.CTkButton(nuc, text="Скан nuclei", fg_color=self.accent,
                      hover_color=self.hover,
                      command=nuclei_scan).pack(pady=4)
        ctk.CTkButton(nuc, text="Обновить шаблоны", fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: run(
                          [sys.executable, WEBATK, "nuclei-update"],
                          "nuclei-update")).pack(pady=4)

        # ---- recon ----
        rec = tabs.tab("Recon")
        dom_var = tk.StringVar()
        src_vars = {name: tk.BooleanVar(value=(name == "subfinder"))
                    for name in ("subfinder", "amass", "dnsenum",
                                 "theHarvester")}
        ctk.CTkEntry(rec, textvariable=dom_var,
                     placeholder_text="домен (example.ru)",
                     fg_color=PANEL2, border_color=BORDER).pack(
            fill="x", padx=14, pady=8)
        row5 = ctk.CTkFrame(rec, fg_color=PANEL)
        row5.pack(fill="x", padx=14)
        for name, var in src_vars.items():
            ctk.CTkCheckBox(row5, text=name, variable=var,
                            fg_color=self.accent,
                            hover_color=self.hover).pack(
                side="left", padx=4)
        ctk.CTkButton(rec, text="Пассивный recon + httpx",
                      fg_color=self.accent, hover_color=self.hover,
                      command=lambda: run(
                          [sys.executable, WEBATK, "recon", "--domain",
                           dom_var.get(), "--sources",
                           ",".join(k for k, v in src_vars.items()
                                    if v.get()), "--run"],
                          "recon")).pack(pady=8)

        # ---- ioc ----
        ioc = tabs.tab("IOC")
        pcap_var = tk.StringVar()
        row6 = ctk.CTkFrame(ioc, fg_color=PANEL)
        row6.pack(fill="x", padx=14, pady=8)
        ctk.CTkEntry(row6, textvariable=pcap_var, width=460,
                     placeholder_text="путь к .pcap/.pcapng",
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=(0, 6))
        ctk.CTkButton(row6, text="…", width=36, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: pcap_var.set(
                          filedialog.askopenfilename(
                              filetypes=[("PCAP", "*.pcap *.pcapng"),
                                         ("All", "*.*")]) or
                          pcap_var.get())).pack(side="left")
        out_text = ctk.CTkTextbox(ioc, fg_color=PANEL2, border_width=0,
                                  corner_radius=8)
        out_text.pack(fill="both", expand=True, padx=14, pady=8)
        self._setup_tags(out_text)

        def iocs():
            import webatk as wa
            res = wa.iocs_from_pcap(pcap_var.get())
            out_text.configure(state="normal")
            out_text.delete("1.0", "end")
            out_text.insert("end", json.dumps(res, ensure_ascii=False,
                                              indent=2))
            out_text.configure(state="disabled")

        ctk.CTkButton(ioc, text="Извлечь IOC", fg_color=self.accent,
                      hover_color=self.hover, command=iocs).pack(pady=4)

        # ---- responder ----
        resp = tabs.tab("Responder")
        riface_var = tk.StringVar(value=cfg.load().get("iface", "lan1"))
        runreal_var = tk.BooleanVar(value=False)
        ctk.CTkEntry(resp, textvariable=riface_var, width=140,
                     fg_color=PANEL2, border_color=BORDER).pack(pady=8)
        ctk.CTkCheckBox(resp, text="реально запустить (не dry-run)",
                        variable=runreal_var, fg_color=self.accent,
                        hover_color=self.hover).pack(pady=4)
        row7 = ctk.CTkFrame(resp, fg_color=PANEL)
        row7.pack(pady=6)
        ctk.CTkButton(row7, text="Старт", width=90,
                      fg_color=self.accent, hover_color=self.hover,
                      command=lambda: run(
                          [sys.executable, WEBATK, "responder", "--iface",
                           riface_var.get()] +
                          (["--run"] if runreal_var.get() else []),
                          "responder")).pack(side="left", padx=4)
        ctk.CTkButton(row7, text="Стоп", width=90, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: run(
                          ["pkill", "-f", "responder -I"],
                          "responder stop")).pack(side="left", padx=4)

        # ---- hashcat ----
        hc = tabs.tab("Hashcat")
        pot_var = tk.StringVar()
        row8 = ctk.CTkFrame(hc, fg_color=PANEL)
        row8.pack(fill="x", padx=14, pady=8)
        ctk.CTkEntry(row8, textvariable=pot_var, width=420,
                     placeholder_text="путь к hashcat potfile",
                     fg_color=PANEL2, border_color=BORDER).pack(
            side="left", padx=(0, 6))
        ctk.CTkButton(row8, text="…", width=36, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: pot_var.set(
                          filedialog.askopenfilename() or
                          pot_var.get())).pack(side="left")
        row9 = ctk.CTkFrame(hc, fg_color=PANEL)
        row9.pack(pady=6)
        ctk.CTkButton(row9, text="Начать мониторинг", width=150,
                      fg_color=self.accent, hover_color=self.hover,
                      command=lambda: self.start_hashwatch(
                          pot_var.get())).pack(side="left", padx=4)
        ctk.CTkButton(row9, text="Стоп", width=80, fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.stop_hashwatch).pack(
            side="left", padx=4)

        # ---- scheduler ----
        plan = tabs.tab("План")
        cron_var = tk.StringVar(value="30 3 * * *")
        prof_var = tk.StringVar(value="Normal")
        ctk.CTkEntry(plan, textvariable=cron_var, width=180,
                     placeholder_text="cron (30 3 * * *)",
                     fg_color=PANEL2, border_color=BORDER).pack(pady=8)
        ctk.CTkOptionMenu(plan, values=["Safe", "Normal", "Aggressive"],
                          variable=prof_var, fg_color=PANEL2,
                          button_color=self.accent,
                          button_hover_color=self.hover).pack(pady=4)
        ctk.CTkButton(plan, text="Добавить задачу", fg_color=self.accent,
                      hover_color=self.hover,
                      command=lambda: run(
                          [sys.executable, SCHED, "--add", cron_var.get(),
                           "--profile", prof_var.get()],
                          "план: добавить")).pack(pady=4)
        ctk.CTkButton(plan, text="Список задач", fg_color=PANEL2,
                      hover_color=BORDER,
                      command=lambda: run(
                          [sys.executable, SCHED, "--list"],
                          "план: список")).pack(pady=4)
        ctk.CTkButton(plan, text="Валидация находок", fg_color=PANEL2,
                      hover_color=BORDER,
                      command=self.open_validate).pack(pady=4)

    def open_validate(self):
        win = ctk.CTkToplevel(self)
        win.title("Валидация находок")
        win.geometry("740x540")
        win.configure(fg_color=BG)
        ctk.CTkLabel(win, text="confirmed — проверено вручную; "
                     "остальные идут в отчёт как potential",
                     text_color=MUTED).pack(anchor="w", padx=14,
                                            pady=(10, 4))
        frame = ctk.CTkScrollableFrame(win, fg_color=PANEL,
                                       corner_radius=12)
        frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        cves = []
        for host in self.results.get("hosts", []):
            for cve in host.get("cves", []):
                cve.setdefault("host", host.get("ip"))
                cves.append(cve)
        repro_vars = []
        if not cves:
            ctk.CTkLabel(frame, text="находок нет", text_color=MUTED).pack(
                pady=16)
        for cve in cves:
            status_var = tk.BooleanVar(
                value=(cve.get("status", "potential") == "confirmed"))
            row = ctk.CTkFrame(frame, fg_color=PANEL2, corner_radius=8)
            row.pack(fill="x", padx=8, pady=3)
            ctk.CTkCheckBox(row, text="confirmed", variable=status_var,
                            fg_color=self.accent,
                            hover_color=self.hover).pack(
                side="left", padx=6)
            ctk.CTkLabel(row, text=f"{cve.get('id')} — "
                         f"{cve.get('description', '')[:70]}",
                         text_color=FG, anchor="w").pack(
                side="left", fill="x", expand=True)
            entry = ctk.CTkEntry(
                frame, placeholder_text="шаги воспроизведения",
                fg_color=PANEL2, border_color=BORDER)
            entry.pack(fill="x", padx=20, pady=(0, 4))
            entry.insert(0, cve.get("reproduction", ""))
            repro_vars.append((cve, status_var, entry))

        def save():
            for cve, status_var, entry in repro_vars:
                cve["status"] = ("confirmed" if status_var.get()
                                 else "potential")
                text = entry.get().strip()
                if text:
                    cve["reproduction"] = text
                else:
                    cve.pop("reproduction", None)
            self.event(f"валидация: обновлено находок {len(repro_vars)}")
            self.toast("Валидация сохранена")
            win.destroy()

        ctk.CTkButton(win, text="Сохранить", fg_color=self.accent,
                      hover_color=self.hover, command=save).pack(pady=8)

    def open_charts(self):
        win = ctk.CTkToplevel(self)
        win.title("Графики")
        win.geometry("980x650")
        win.configure(fg_color=BG)
        hosts = self.results.get("hosts", [])

        severity = {"critical": 0, "high": 0, "medium": 0,
                    "low": 0, "info": 0}
        for host in hosts:
            for cve in host.get("cves", []):
                key = cve.get("severity", "info")
                severity[key] = severity.get(key, 0) + 1
        total = sum(severity.values())

        c1 = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c1.place(x=10, y=10, width=330, height=300)
        cx, cy, r = 165, 150, 110
        colors = [("#ef4444", "critical"), ("#f97316", "high"),
                  ("#f59e0b", "medium"), ("#22d3ee", "low"),
                  ("#8b5cf6", "info")]
        start = 90
        for color, key in colors:
            if total:
                extent = -360 * severity[key] / total
                c1.create_arc(cx - r, cy - r, cx + r, cy + r,
                              start=start, extent=extent,
                              fill=color, outline=BG)
                start += extent
        c1.create_oval(cx - 60, cy - 60, cx + 60, cy + 60,
                       fill=PANEL, outline="")
        c1.create_text(cx, cy, text=str(total), fill=FG,
                       font=("DejaVu Sans", 20, "bold"))
        c1.create_text(cx, cy + 22, text="CVE", fill=MUTED,
                       font=("DejaVu Sans", 9))
        ly = 18
        for color, key in colors:
            c1.create_rectangle(10, ly, 24, ly + 12, fill=color, outline="")
            c1.create_text(32, ly + 6, anchor="w",
                           text=f"{key}: {severity[key]}", fill=FG,
                           font=("DejaVu Sans", 9))
            ly += 22

        c2 = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c2.place(x=350, y=10, width=620, height=300)
        c2.create_text(10, 14, anchor="w", text="Порты по хостам",
                       fill=MUTED, font=("DejaVu Sans", 9))
        if hosts:
            maxn = max(1, max(len(h.get("ports", [])) for h in hosts))
            bw = 600 / len(hosts)
            for i, host in enumerate(hosts):
                n = len(host.get("ports", []))
                bh = 240 * n / maxn
                x0 = 20 + i * bw + bw * 0.15
                x1 = 20 + i * bw + bw * 0.85
                y1 = 280
                y0 = y1 - bh
                c2.create_rectangle(x0, y0, x1, y1, fill=ACCENT,
                                    outline="")
                c2.create_text((x0 + x1) / 2, y1 + 10,
                               text=host.get("ip", "?").split(".")[-1],
                               fill=MUTED, font=("DejaVu Sans", 7))

        c3 = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c3.place(x=10, y=320, width=960, height=310)
        c3.create_text(10, 14, anchor="w",
                       text="Сервисы (по имени порта)", fill=MUTED,
                       font=("DejaVu Sans", 9))
        counts = {}
        for host in hosts:
            for port in host.get("ports", []):
                name = port.get("name") or str(port.get("port"))
                counts[name] = counts.get(name, 0) + 1
        items = sorted(counts.items(), key=lambda x: -x[1])[:12]
        if items:
            maxc = max(v for _, v in items)
            y = 40
            for name, n in items:
                bar = 700 * n / maxc
                c3.create_rectangle(130, y, 130 + bar, y + 16,
                                    fill=ACCENT2, outline="")
                c3.create_text(122, y + 8, anchor="e", text=name,
                               fill=FG, font=("DejaVu Sans", 9))
                c3.create_text(136 + bar, y + 8, anchor="w", text=str(n),
                               fill=MUTED, font=("DejaVu Sans", 9))
                y += 22

    def reverse_file(self):
        path = filedialog.askopenfilename(
            title="Файл для статического анализа")
        if not path:
            return
        self.run_linear([sys.executable, REVENG, "--file", path,
                         "--mode", "all"],
                        "reverse: " + os.path.basename(path))


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
