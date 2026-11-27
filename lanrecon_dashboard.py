#!/usr/bin/env python3
"""
lanrecon_dashboard.py — dark interactive dashboard for lanrecon.

ONLY use on networks / devices you own or are authorized to test.
Run as root for -sS/-O and MITM:

    sudo python3 lanrecon_dashboard.py
"""
import chain as chain_mod
import config as cfg
import datetime as dt
import json
import math
import os
import queue
import re
import shlex
import shutil
import signal
import service_actions as sa
import subprocess
import sys
import threading
import webbrowser

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(HERE, "lanrecon.py")
SERVICE = os.path.join(HERE, "service_actions.py")
FAST_PY = os.path.join(HERE, "fastscan.py")
FAST_RUST = os.path.join(HERE, "fastscan")
MY_OBJECTS = os.path.join(HERE, "my_objects.json")
PIPELINE = os.path.join(HERE, "pipeline.py")
ORCH = os.path.join(HERE, "orchestrator.py")
DEPS = os.path.join(HERE, "deps.py")
REPORT = os.path.join(HERE, "report.py")
ENRICH = os.path.join(HERE, "enrich.py")
WIFI = os.path.join(HERE, "wifi.py")
MITM = os.path.join(HERE, "mitm.py")
MAP_GEOJSON = os.path.join(HERE, "map.geojson")

# ------------------------------------------------------------------ palette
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

NODE_COLORS = {"web": ACCENT2, "db": GOLD, "none": "#4a4a66"}
WEB_PORTS = {"80", "443", "3000", "3001", "8008", "8080", "8443"}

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


def humanize(line):
    """Turn raw engine/nmap log lines into short human sentences."""
    line = line.rstrip("\n")
    m = re.match(r"\[(\d{2}:\d{2}:\d{2})\]\s+(\w+)\s+(.*)", line)
    ts = m.group(1) if m else ""
    lvl = m.group(2) if m else ""
    msg = m.group(3) if m else line

    rules = [
        (r"^live hosts: (\d+)$", r"Найдено хостов: \1"),
        (r"^scanning (\S+)(.*)$", r"Сканирую \1"),
        (r"^sniffing on (\S+)", r"Сниффинг на \1"),
        (r"^sniff stopped", "Сниффинг остановлен"),
        (r"^report -> (.*)$", r"Отчёт сохранён: \1"),
        (r"^web probe \((\d+) urls\)", r"Веб-проверка: \1 URL"),
        (r"^nuclei scan", "Nuclei: проверка уязвимостей"),
        (r"^MITM: (.*)$", r"MITM: \1"),
        (r"^MITM will auto-stop in (\d+)s", r"MITM завершится через \1 с"),
        (r"^MITM stopped, ARP restored", "MITM остановлен, ARP восстановлен"),
        (r"^RUN (.*)$", r"Запуск: \1"),
        (r"^run (.*)$", r"Запуск: \1"),
        (r"^rc=(\d+).*", r"Команда завершилась с кодом \1"),
        (r"timeout after (\d+)s: (.*)", r"Таймаут \1 с: \2"),
        (r"not root.*", "Нет root: часть возможностей недоступна"),
        (r"scapy not available.*", "scapy не найден — MITM пропущен"),
        (r"dry-run: .*skipped", "Тестовый прогон: фаза пропущена"),
        (r"report ->", "Отчёт"),
    ]
    for pat, rep in rules:
        new = re.sub(pat, rep, msg, flags=re.I)
        if new != msg:
            msg = new
            break

    if not msg.strip():
        return None
    if lvl in ("ERROR", "CRITICAL"):
        return f"⛔ {msg}"
    if lvl == "WARNING":
        return f"⚠ {msg}"
    if lvl == "INFO":
        return f"• {msg}"
    if ts:
        return f"[{ts}] {msg}"
    return msg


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


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def round_rect(canvas, x1, y1, x2, y2, r=14, **kw):
    """Rounded rectangle on a Canvas (smooth polygon approximation)."""
    pts = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]
    return canvas.create_polygon(pts, smooth=True, **kw)


# ------------------------------------------------------------------ graph
class NetworkGraph(tk.Canvas):
    def __init__(self, master, on_action=None, **kw):
        super().__init__(master, bg=PANEL, highlightthickness=0, **kw)
        self.on_action = on_action
        self.gateway = "GW"
        self.hosts = []
        self.nodes = []
        self._tip = None
        self.bind("<Motion>", self._motion)
        self.bind("<Button-1>", self._click)
        self.bind("<Leave>", lambda e: self._hide_tip())
        self.bind("<Configure>", lambda e: self.render())

    def set_data(self, gateway, hosts):
        self.gateway, self.hosts = gateway, hosts
        self.render()

    def render(self):
        self.delete("all")
        w = self.winfo_width() or 700
        h = self.winfo_height() or 500
        round_rect(self, 6, 6, w - 6, h - 6, r=18,
                   fill="#191926", outline=BORDER)
        cx, cy = w / 2, h / 2
        R = min(w, h) * 0.36
        self.nodes = []

        self.create_oval(cx - 28, cy - 28, cx + 28, cy + 28,
                         fill=ACCENT, outline="")
        self.create_text(cx, cy, text="GW", fill="white",
                         font=("TkDefaultFont", 10, "bold"))

        n = len(self.hosts)
        for i, host in enumerate(self.hosts):
            ang = 2 * math.pi * i / max(n, 1) - math.pi / 2
            x, y = cx + R * math.cos(ang), cy + R * math.sin(ang)
            self.create_line(cx, cy, x, y, fill=BORDER, width=1)
            r = 18
            color = self._color(host)
            outline = GOLD if host.get("label") else ""
            self.create_oval(x - r, y - r, x + r, y + r,
                             fill=color, outline=outline, width=2,
                             tags=("node",))
            label = host.get("ip", "?").split(".")[-1]
            self.create_text(x, y, text=label, fill="#0d0d15",
                             font=("TkDefaultFont", 9, "bold"), tags=("node",))
            self.nodes.append({"ip": host.get("ip"), "x": x, "y": y,
                               "r": r, "host": host})

        if not self.hosts:
            self.create_text(cx, cy + 60,
                             text="нет данных — загрузи results.json или запусти скан",
                             fill=MUTED, font=("TkDefaultFont", 10))

    def _color(self, host):
        if host.get("label"):
            return GOLD
        ports = host.get("ports", [])
        if not ports:
            return NODE_COLORS["none"]
        names = {p.get("name", "") for p in ports}
        if names & {"http", "https", "http-proxy", "ssl"}:
            return NODE_COLORS["web"]
        return ACCENT2

    def _node_at(self, x, y):
        for nd in self.nodes:
            if (x - nd["x"]) ** 2 + (y - nd["y"]) ** 2 <= nd["r"] ** 2:
                return nd
        return None

    def _motion(self, e):
        nd = self._node_at(e.x, e.y)
        if nd:
            self.configure(cursor="hand2")
            self._show_tip(nd, e.x, e.y)
        else:
            self.configure(cursor="")
            self._hide_tip()

    def _show_tip(self, nd, mx, my):
        self._hide_tip()
        host = nd["host"]
        ports = ", ".join(str(p["port"]) for p in host.get("ports", [])) or "нет"
        geo = host.get("geo") or {}
        if geo.get("country"):
            geostr = (f"{geo.get('country')} {geo.get('city', '')} "
                      f"ASN {geo.get('asn', '')}").strip()
        elif geo.get("private"):
            geostr = "локальная сеть"
        else:
            geostr = ""
        label = f"★ {host['label']}" if host.get("label") else ""
        text = "\n".join(x for x in (
            f"{host.get('ip')}  {host.get('vendor', '')}".strip(),
            label,
            host.get("hostname", ""),
            f"порты: {ports}",
            geostr,
        ) if x.strip())
        self._tip = self.create_text(mx + 16, my + 16, text=text, anchor="nw",
                                     fill=FG, font=("TkFixedFont", 9),
                                     tags=("tip",))
        bbox = self.bbox(self._tip)
        if bbox:
            rect = self.create_rectangle(bbox[0] - 8, bbox[1] - 6,
                                         bbox[2] + 8, bbox[3] + 6,
                                         fill=PANEL2, outline=ACCENT,
                                         tags=("tip",))
            self.tag_lower(rect, self._tip)

    def _hide_tip(self):
        if self._tip:
            self.delete("tip")
            self._tip = None

    def _click(self, e):
        nd = self._node_at(e.x, e.y)
        if nd and self.on_action:
            self.on_action(nd["host"], e.x_root, e.y_root)


# ------------------------------------------------------------------ dashboard
class Dashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("LAN Recon Dashboard — own devices only")
        self.geometry("1240x800")
        self.configure(bg=BG)
        self.option_add("*Font", ("DejaVu Sans", 10))
        try:
            self.attributes("-alpha", 0.95)
        except tk.TclError:
            pass
        self._alpha_on = True

        self.results = {"hosts": []}
        self.chain = list(chain_mod.default_chain())
        self.results_path = None
        self.pending_reload = None
        self.last_outdir = None
        self.proc = None
        self.q = queue.Queue()
        self.log_win = None
        self.log_text = None
        self.plugin_win = None
        self.selected = None
        self.busy = False
        self.run_kind = None
        self.graph = None
        self.graph_win = None
        self.float_win = None
        self.float_events = None
        self.float_log = None
        self.cmd_history = []
        self.history_idx = 0

        self.my_objects = {}
        if os.path.exists(MY_OBJECTS):
            try:
                for obj in load_json(MY_OBJECTS).get("hosts", []):
                    if obj.get("ip"):
                        self.my_objects[obj["ip"]] = obj
            except Exception:  # noqa: BLE001
                self.my_objects = {}

        self.opts = {
            "full": tk.BooleanVar(value=False),
            "vuln": tk.BooleanVar(value=False),
            "udp": tk.BooleanVar(value=False),
            "sniff": tk.BooleanVar(value=True),
            "web": tk.BooleanVar(value=False),
            "nuclei": tk.BooleanVar(value=False),
            "searchsploit": tk.BooleanVar(value=False),
            "mitm": tk.BooleanVar(value=False),
            "geo": tk.BooleanVar(value=False),
            "debug": tk.BooleanVar(value=True),
        }
        self.iface_var = tk.StringVar()
        self.cidr_var = tk.StringVar()
        self.victim_var = tk.StringVar()
        self.gw_var = tk.StringVar()
        self.extra_var = tk.StringVar()

        self._build()
        self.after(100, self._poll)
        self.bind("<Control-k>", lambda e: self.open_palette())
        self.bind("<Configure>", self._reposition_float)
        if os.geteuid() != 0:
            self.event("⚠ Не root: -sS/-O и MITM недоступны. Запусти: "
                       "sudo python3 lanrecon_dashboard.py")

    # ------------------------------------------------------------- ui build
    def _entry(self, parent, var, width=18):
        return tk.Entry(parent, textvariable=var, width=width, bg=PANEL2,
                        fg=FG, insertbackground=FG, relief="flat",
                        highlightthickness=1, highlightbackground=BORDER)

    def _btn(self, parent, text, cmd, accent=False):
        bg = ACCENT if accent else PANEL2
        fg = "white" if accent else FG
        hover = "#6a4dff" if accent else "#30304a"
        button = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg,
                           activebackground=ACCENT2,
                           activeforeground="#0d0d15",
                           relief="flat", bd=0, padx=12, pady=6,
                           highlightthickness=0, cursor="hand2")
        button.bind("<Enter>", lambda e: button.configure(bg=hover))
        button.bind("<Leave>", lambda e: button.configure(bg=bg))
        return button

    def _config_tags(self, widget):
        widget.tag_configure("err", foreground="#f87171")
        widget.tag_configure("cve", foreground=GOLD)
        widget.tag_configure("warn", foreground="#fbbf24")
        widget.tag_configure("cmd", foreground=ACCENT2)
        widget.tag_configure("ok", foreground="#34d399")

    def _insert_line(self, widget, line):
        widget.configure(state="normal")
        tag = tag_for(line)
        if tag:
            widget.insert("end", line + "\n", tag)
        else:
            widget.insert("end", line + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _make_drawer(self, parent):
        frame = tk.Frame(parent, bg=PANEL, width=250)
        canvas = tk.Canvas(frame, bg=PANEL, highlightthickness=0, width=232)
        scroll = tk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=PANEL)
        inner.bind("<Configure>",
                   lambda e: canvas.configure(
                       scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw", width=216)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True, padx=4, pady=4)
        scroll.pack(side="right", fill="y")

        def section(title):
            tk.Label(inner, text=title, bg=PANEL, fg=MUTED,
                     anchor="w").pack(fill="x", padx=4, pady=(10, 2))

        def add(label, cmd):
            self._btn(inner, label, cmd).pack(fill="x", padx=4, pady=2)

        section("Скан")
        add("Запуск", self.start)
        add("Стоп", self.stop)
        add("Быстрый скан", self.fast_scan)
        add("Загрузить JSON", self.load_json)

        section("Настройки")
        add("Плагины", self.open_plugins)
        add("Цепочки", self.open_chain_builder)
        add("Прозрачность", self.toggle_alpha)
        add("Докрутить тулзы", self.install_deps)
        add("Тулзы (check)", self.preflight)
        add("Логи", self.open_logs)

        section("Анализ")
        add("Граф (визуализация)", self.open_graph)
        add("Связи (link)", self.open_link_analysis)
        add("Карта (GeoIP)", self.open_map)
        add("Пончик", self.open_donut)
        add("Оркестратор", lambda: self.open_orchestrator(False))
        add("Конвейер: план", lambda: self.open_pipeline(False))
        add("Конвейер: выполнить", lambda: self.open_pipeline(True))

        section("Действия")
        add("Авто (по узлу)", self.open_auto)
        add("MITM", self.open_mitm)
        add("Wi-Fi", self.open_wifi)
        add("Отчёт", self.export_report)
        add("CVE", self.enrich_cves)

        section("По узлу")
        for label, action in (("Web", "web"), ("Nuclei", "nuclei"),
                              ("SMB", "smb"), ("SSH", "ssh"),
                              ("DNS", "dns")):
            add(label, lambda a=action: self.service_action(a))

        section("Цель MITM")
        tk.Label(inner, text="victim", bg=PANEL, fg=MUTED).pack(
            anchor="w", padx=4)
        self._entry(inner, self.victim_var, 16).pack(fill="x", padx=4)
        tk.Label(inner, text="gw", bg=PANEL, fg=MUTED).pack(
            anchor="w", padx=4)
        self._entry(inner, self.gw_var, 16).pack(fill="x", padx=4)

        return frame

    def toggle_drawer(self):
        if not getattr(self, "drawer_visible", False):
            self.drawer.place(x=-250, y=0, relheight=1, width=250)
            self.drawer.lift()
            self.drawer_visible = True
            self._slide(0)
        else:
            self.drawer_visible = False
            self._slide(-250, hide=True)

    def _slide(self, target, hide=False):
        if not self.drawer.winfo_exists():
            return
        current = self.drawer.winfo_x()
        step = 14 if target > current else -14
        nxt = current + step
        if (step > 0 and nxt > target) or (step < 0 and nxt < target):
            nxt = target
        self.drawer.place(x=nxt, y=0, relheight=1, width=250)
        if nxt != target:
            self.after(12, lambda: self._slide(target, hide))
        elif hide:
            self.drawer.place_forget()

    def _build(self):
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=10, pady=(10, 4))
        tk.Frame(self, bg=ACCENT, height=2).pack(fill="x", padx=10)

        self._btn(top, "☰", self.toggle_drawer, accent=True).pack(
            side="left", padx=(0, 10))
        tk.Label(top, text="LAN RECON", bg=BG, fg=ACCENT,
                 font=("TkDefaultFont", 14, "bold")).pack(side="left", padx=(0, 14))

        tk.Label(top, text="iface", bg=BG, fg=MUTED).pack(side="left")
        self.iface_cb = ttk.Combobox(top, textvariable=self.iface_var,
                                     width=10, state="readonly")
        self.iface_cb.pack(side="left", padx=(2, 10))
        self.iface_cb["values"] = list_ifaces()
        conf = cfg.load()
        if self.iface_cb["values"]:
            preferred = conf.get("iface")
            if preferred in self.iface_cb["values"]:
                self.iface_var.set(preferred)
            else:
                self.iface_var.set(default_iface()
                                   or self.iface_cb["values"][0])
        if conf.get("cidr") and not self.cidr_var.get():
            self.cidr_var.set(conf["cidr"])

        tk.Label(top, text="CIDR", bg=BG, fg=MUTED).pack(side="left")
        self._entry(top, self.cidr_var, 16).pack(side="left", padx=(2, 10))

        self._btn(top, "Логи", self.open_float_logs).pack(side="left", padx=4)
        self._btn(top, "Графики", self.open_charts).pack(side="left", padx=4)
        self._btn(top, "⌘K", self.open_palette).pack(side="left", padx=4)

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=10, pady=6)

        self.drawer_visible = False
        self.drawer = self._make_drawer(body)

        self.center = tk.Frame(body, bg=BG)
        self.center.pack(side="left", fill="both", expand=True)

        tk.Label(self.center, text="Мини-консоль (ввод → Enter)",
                 bg=BG, fg=MUTED, anchor="w").pack(fill="x", pady=(0, 2))
        self.console = tk.Text(self.center, bg=PANEL, fg=FG, wrap="word",
                               relief="flat", highlightthickness=0,
                               insertbackground=FG)
        self.console.pack(fill="both", expand=True)
        self.console.configure(state="disabled")
        self._config_tags(self.console)

        cmd_bar = tk.Frame(self.center, bg=BG)
        cmd_bar.pack(fill="x", pady=(4, 0))
        tk.Label(cmd_bar, text="›", bg=BG, fg=ACCENT2,
                 font=("DejaVu Sans", 12, "bold")).pack(side="left")
        self.cmd_var = tk.StringVar()
        self.cmd_entry = tk.Entry(cmd_bar, textvariable=self.cmd_var,
                                  bg=PANEL2, fg=FG, insertbackground=FG,
                                  relief="flat", highlightthickness=1,
                                  highlightbackground=BORDER)
        self.cmd_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.cmd_entry.bind("<Return>", lambda e: self.run_console())
        self.cmd_entry.bind("<Up>", self._history_up)
        self.cmd_entry.bind("<Down>", self._history_down)
        self.cmd_entry.bind("<Tab>", self._complete)
        self.cmd_entry.bind("<Control-l>", lambda e: self.clear_console())
        self._btn(cmd_bar, "Выполнить",
                  self.run_console).pack(side="left", padx=2)
        self._btn(cmd_bar, "Очистить",
                  self.clear_console).pack(side="left", padx=2)
        self._btn(cmd_bar, "Граф",
                  self.open_graph).pack(side="left", padx=2)

        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *a: self.render_all())

        right = tk.Frame(body, bg=BG, width=470)
        right.pack(side="right", fill="y", padx=(8, 0))
        right.pack_propagate(False)

        bar = tk.Frame(right, bg=BG)
        bar.pack(fill="x")
        tk.Label(bar, text="Вывод", bg=BG, fg=MUTED).pack(side="left")
        self._btn(bar, "Очистить", self.clear_log).pack(side="right", padx=2)
        self._btn(bar, "Сохранить", self.save_log).pack(side="right", padx=2)
        self._btn(bar, "↗ отдельно",
                  self.open_float_logs).pack(side="right", padx=2)

        self.nb = ttk.Notebook(right)
        self.nb.pack(fill="both", expand=True, pady=(4, 0))
        self.events_tab = tk.Frame(self.nb, bg=PANEL)
        self.log_tab = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.events_tab, text="События")
        self.nb.add(self.log_tab, text="Логи")

        self.events = tk.Text(self.events_tab, bg=PANEL, fg=FG, wrap="word",
                              relief="flat", highlightthickness=0,
                              insertbackground=FG)
        self.events.pack(fill="both", expand=True)
        self.events.configure(state="disabled")
        self._config_tags(self.events)

        self.log_text = tk.Text(self.log_tab, bg=PANEL, fg=FG, wrap="none",
                                relief="flat", highlightthickness=0,
                                insertbackground=FG)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")
        self._config_tags(self.log_text)

        self.status = tk.StringVar(value="готов")
        tk.Label(self, textvariable=self.status, bg=BG, fg=MUTED,
                 anchor="w").pack(fill="x", padx=12, pady=(0, 6))

    # ------------------------------------------------------------- helpers
    def event(self, text):
        if not text:
            return
        self._insert_line(self.events, text)
        if self.float_events and self.float_events.winfo_exists():
            self._insert_line(self.float_events, text)

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.event(f"Скопировано: {text}")

    # ------------------------------------------------------------- windows
    def open_logs(self):
        self.open_float_logs()

    def open_float_logs(self):
        if self.float_win and self.float_win.winfo_exists():
            self.float_win.lift()
            return
        win = tk.Toplevel(self)
        win.title("События / Логи")
        win.configure(bg=BG)
        self._place_right(win)
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        ev_tab = tk.Frame(nb, bg=PANEL)
        log_tab = tk.Frame(nb, bg=PANEL)
        nb.add(ev_tab, text="События")
        nb.add(log_tab, text="Логи")
        self.float_events = tk.Text(ev_tab, bg=PANEL, fg=FG, wrap="word")
        self.float_events.pack(fill="both", expand=True)
        self.float_events.configure(state="disabled")
        self.float_log = tk.Text(log_tab, bg=PANEL, fg=FG, wrap="none")
        self.float_log.pack(fill="both", expand=True)
        self.float_log.configure(state="disabled")
        self._config_tags(self.float_events)
        self._config_tags(self.float_log)
        for widget, source in ((self.float_events, self.events),
                               (self.float_log, self.log_text)):
            widget.configure(state="normal")
            widget.insert("end", source.get("1.0", "end"))
            widget.configure(state="disabled")
        self.float_win = win
        win.protocol("WM_DELETE_WINDOW", self._close_float)

    def _place_right(self, win, width=540):
        try:
            height = max(420, self.winfo_height())
            x = self.winfo_rootx() + self.winfo_width() + 8
            y = self.winfo_rooty()
            win.geometry(f"{width}x{height}+{x}+{y}")
        except tk.TclError:
            pass

    def _reposition_float(self, event=None):
        if self.float_win and self.float_win.winfo_exists():
            self._place_right(self.float_win)

    def _close_float(self):
        if self.float_win and self.float_win.winfo_exists():
            self.float_win.destroy()
        self.float_win = None
        self.float_events = None
        self.float_log = None

    def open_graph(self):
        if self.graph_win and self.graph_win.winfo_exists():
            self.graph_win.lift()
            return
        win = tk.Toplevel(self)
        win.title("Визуализация — сеть")
        win.geometry("1000x700")
        win.configure(bg=BG)
        top = tk.Frame(win, bg=BG)
        top.pack(fill="x", padx=8, pady=6)
        tk.Label(top, text="Фильтр", bg=BG, fg=MUTED).pack(side="left")
        tk.Entry(top, textvariable=self.filter_var, bg=PANEL2, fg=FG,
                 insertbackground=FG, relief="flat").pack(
            side="left", fill="x", expand=True, padx=6)
        self.graph = NetworkGraph(win, on_action=self.on_node_action,
                                  width=960, height=620)
        self.graph.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.graph_win = win
        win.protocol("WM_DELETE_WINDOW", self._close_graph)
        self.render_all()

    def _close_graph(self):
        if self.graph_win and self.graph_win.winfo_exists():
            self.graph_win.destroy()
        self.graph_win = None
        self.graph = None

    def expand_alias(self, text):
        parts = text.split()
        if parts and parts[0] in ALIASES:
            return " ".join([ALIASES[parts[0]]] + parts[1:])
        return text

    def _history_up(self, event=None):
        if not self.cmd_history:
            return "break"
        if self.history_idx > 0:
            self.history_idx -= 1
        self.cmd_var.set(self.cmd_history[self.history_idx])
        self.cmd_entry.icursor("end")
        return "break"

    def _history_down(self, event=None):
        if not self.cmd_history:
            return "break"
        if self.history_idx < len(self.cmd_history) - 1:
            self.history_idx += 1
            self.cmd_var.set(self.cmd_history[self.history_idx])
        else:
            self.history_idx = len(self.cmd_history)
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
                full = os.path.join(base, completion)
                if os.path.isdir(full):
                    completion += "/"
                new = text[:-len(prefix)] + (
                    os.path.join(base, completion) if base != "." else completion)
                self.cmd_var.set(new)
            else:
                common = os.path.commonprefix(matches)
                if len(common) > len(frag):
                    new = text[:-len(prefix)] + (
                        os.path.join(base, common) if base != "." else common)
                    self.cmd_var.set(new)
                else:
                    self._console_append("  " + "  ".join(matches[:20]))
            self.cmd_entry.icursor("end")
            return "break"

        choices = sorted(set(ALIASES) | {
            "lanrecon", "python3", "pip", "ls", "cd", "pwd", "cat", "nmap",
        })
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
        self.cmd_entry.icursor("end")
        return "break"

    def run_console(self):
        raw = self.cmd_var.get().strip()
        if not raw:
            return
        self.cmd_var.set("")
        command = self.expand_alias(raw)
        if not self.cmd_history or self.cmd_history[-1] != raw:
            self.cmd_history.append(raw)
            if len(self.cmd_history) > 300:
                self.cmd_history.pop(0)
        self.history_idx = len(self.cmd_history)
        self._console_append(f"$ {raw}")
        self._log_raw(f"$ {raw}")
        if command != raw:
            self._console_append(f"  → {command}")
            self._log_raw(f"  → {command}")

        def worker():
            try:
                proc = subprocess.Popen(
                    command, shell=True, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, bufsize=1,
                    encoding="utf-8", errors="replace", cwd=HERE)
                for line in proc.stdout:
                    self.q.put(("console", line.rstrip("\n")))
                proc.wait()
                self.q.put(("console", f"[exit {proc.returncode}]"))
            except Exception as exc:  # noqa: BLE001
                self.q.put(("console", f"[error] {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _console_append(self, text):
        self._insert_line(self.console, text)

    def clear_console(self):
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")

    def _log_raw(self, line):
        self._insert_line(self.log_text, line)
        if self.float_log and self.float_log.winfo_exists():
            self._insert_line(self.float_log, line)

    def clear_log(self):
        for widget in (self.events, self.log_text):
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.configure(state="disabled")

    def save_log(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log", "*.log"), ("All", "*.*")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write("== События ==\n")
            f.write(self.events.get("1.0", "end"))
            f.write("\n== Логи ==\n")
            f.write(self.log_text.get("1.0", "end"))
        self.event(f"Сохранено: {path}")

    def open_plugins(self):
        if self.plugin_win and self.plugin_win.winfo_exists():
            self.plugin_win.lift()
            return
        self.plugin_win = tk.Toplevel(self)
        self.plugin_win.title("Плагины / флаги")
        self.plugin_win.geometry("420x440")
        self.plugin_win.configure(bg=BG)

        labels = [
            ("full", "Полный скан (-p-)"),
            ("vuln", "vuln-скрипты (CVE)"),
            ("udp", "UDP top-50"),
            ("sniff", "Сниффинг (tcpdump)"),
            ("web", "Web (httpx)"),
            ("nuclei", "Nuclei (CVE)"),
            ("searchsploit", "searchsploit"),
            ("mitm", "MITM / ARP-poison"),
            ("geo", "GeoIP / ASN (публичные IP)"),
            ("debug", "debug"),
        ]
        for key, label in labels:
            tk.Checkbutton(
                self.plugin_win, text=label, variable=self.opts[key],
                bg=BG, fg=FG, selectcolor=PANEL2, activebackground=BG,
                activeforeground=FG, anchor="w").pack(fill="x", padx=14, pady=2)

        tk.Label(self.plugin_win, text="Доп. аргументы", bg=BG, fg=MUTED,
                 anchor="w").pack(fill="x", padx=14, pady=(10, 2))
        self._entry(self.plugin_win, self.extra_var, 34).pack(
            fill="x", padx=14)

        self._btn(self.plugin_win, "Закрыть", self.plugin_win.destroy,
                  accent=True).pack(pady=12)

    # ------------------------------------------------------------- data
    def load_json(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON", "*.json"), ("All", "*.*")])
        if not path:
            return
        try:
            self.results = load_json(path)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("JSON", str(exc))
            return
        self.results_path = path
        self.render_all()
        self.event(f"Загружено: {path}")

    def render_all(self):
        hosts = self.results.get("hosts", [])
        flt = (self.filter_var.get()
               if hasattr(self, "filter_var") else "").strip().lower()
        if flt:
            hosts = [h for h in hosts
                     if flt in " ".join(str(h.get(k, "")) for k in
                                        ("ip", "vendor", "label",
                                         "hostname")).lower()]
        for host in hosts:
            obj = self.my_objects.get(host.get("ip")) or {}
            if obj.get("label"):
                host["label"] = obj["label"]
        gw = self.gw_var.get().strip() or "GW"
        if self.graph and self.graph.winfo_exists():
            self.graph.set_data(gw, hosts)
        if hasattr(self, "chart"):
            self.draw_chart(hosts)

    def draw_chart(self, hosts):
        c = self.chart
        c.delete("all")
        w = c.winfo_width() or 320
        h = c.winfo_height() or 140
        round_rect(c, 4, 4, w - 4, h - 4, r=12,
                   fill="#191926", outline="")
        if not hosts:
            c.create_text(w / 2, h / 2, text="нет данных", fill=MUTED)
            return
        maxn = max(len(x.get("ports", [])) for x in hosts) or 1
        bw = (w - 24) / len(hosts)
        for i, hst in enumerate(hosts):
            n = len(hst.get("ports", []))
            bh = (h - 34) * n / maxn
            x0 = 12 + i * bw + bw * 0.15
            x1 = 12 + i * bw + bw * 0.85
            y1 = h - 22
            y0 = y1 - bh
            color = GOLD if hst.get("label") else ACCENT
            c.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
            c.create_text((x0 + x1) / 2, y1 + 9,
                          text=hst.get("ip", "?").split(".")[-1],
                          fill=MUTED, font=("TkDefaultFont", 7))
            c.create_text((x0 + x1) / 2, y0 - 6, text=str(n),
                          fill=FG, font=("TkDefaultFont", 8, "bold"))

    def show_host(self, host):
        self.selected = host
        self.event("—" * 40)
        self.event(f"Хост: {host.get('ip')}")
        if host.get("label"):
            self.event(f"★ моё: {host['label']}")
        if host.get("hostname"):
            self.event(f"Имя: {host['hostname']}")
        if host.get("vendor"):
            self.event(f"Вендор: {host['vendor']}")
        if host.get("os"):
            self.event(f"ОС: {', '.join(host['os'])}")
        geo = host.get("geo") or {}
        if geo.get("country"):
            self.event(f"Geo: {geo.get('country')} {geo.get('city', '')} "
                       f"ASN {geo.get('asn', '')}")
        for p in host.get("ports", []):
            svc = " ".join(x for x in (p.get("name"), p.get("product"),
                                       p.get("version")) if x)
            self.event(f"  {p['port']}/{p.get('proto')} {svc}".rstrip())

    def on_node_action(self, host, x_root, y_root):
        self.show_host(host)
        m = tk.Menu(self, tearoff=0, bg=PANEL2, fg=FG,
                    activebackground=ACCENT, activeforeground="white")
        m.add_command(label="Показать отчёт", command=lambda: self.show_host(host))
        m.add_command(label="Пересканировать хост",
                      command=lambda: self.rescan_host(host))
        m.add_command(label="Скопировать IP", command=lambda: self._copy(host["ip"]))
        m.add_separator()
        m.add_command(label="Заполнить MITM (victim=этот)",
                      command=lambda: self.quick_mitm(host))
        m.tk_popup(x_root, y_root)

    def rescan_host(self, host):
        self.cidr_var.set(f"{host['ip']}/32")
        self.event(f"Пересканирование {host['ip']} — нажми «Запуск»")

    def quick_mitm(self, host):
        self.victim_var.set(host["ip"])
        self.event(f"MITM: victim={host['ip']} — проверь Gateway и флаги")

    # ------------------------------------------------------------- linear run
    def run_linear(self, cmd, note=""):
        if self.busy or self.proc:
            self.event("⚠ Линейный режим: дождись завершения текущей задачи")
            return
        self.open_logs()
        if note:
            self.event(f"— {note}")
        self.event("Команда: " + " ".join(shlex.quote(c) for c in cmd))
        self.busy = True
        self.run_kind = "linear"
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, encoding="utf-8", errors="replace",
                start_new_session=True,
            )
        except Exception as exc:  # noqa: BLE001
            self.event(f"ошибка запуска: {exc}")
            self.busy = False
            self.run_kind = None
            self.proc = None
            return
        self.status.set("работает...")
        threading.Thread(target=self._reader, args=(self.proc,),
                         daemon=True).start()

    def preflight(self):
        self.run_linear([sys.executable, ENGINE, "--check"],
                        "Проверка инструментов")

    def service_action(self, action):
        if not self.selected:
            messagebox.showwarning("Сервис", "Сначала нажми на устройство в графе")
            return
        host = self.selected
        ip = host.get("ip")
        port = None
        for p in host.get("ports", []):
            if p.get("proto") == "tcp":
                port = p.get("port")
                break
        scheme = "https" if port in ("443", "8443") else "http"
        cmd = [sys.executable, SERVICE, "--action", action, "--host", ip]
        if port:
            cmd += ["--port", str(port)]
        if scheme != "http":
            cmd += ["--scheme", scheme]
        self.run_linear(cmd, f"Сервис {action} → {ip}")

    # ------------------------------------------------------------- run
    def build_cmd(self):
        iface = self.iface_var.get().strip()
        cidr = self.cidr_var.get().strip()
        if not cidr:
            return None
        outdir = f"recon_gui_{dt.datetime.now():%Y%m%d_%H%M%S}"
        self.last_outdir = outdir
        cmd = [sys.executable, ENGINE, "--iface", iface, "--cidr", cidr,
               "--out", outdir]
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
            cmd += ["--mitm", "--victim", self.victim_var.get().strip(),
                    "--gateway", self.gw_var.get().strip()]
        if self.opts["debug"].get():
            cmd += ["--debug"]
        if self.extra_var.get().strip():
            cmd += shlex.split(self.extra_var.get().strip())
        return cmd

    def start(self):
        if self.busy or self.proc:
            self.event("⚠ Линейный режим: уже идёт процесс")
            return
        cmd = self.build_cmd()
        if not cmd:
            messagebox.showwarning("Нужны данные", "Укажи CIDR.")
            return
        self.open_logs()
        self.event("Запуск скана ...")
        self.busy = True
        self.run_kind = "engine"
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, encoding="utf-8", errors="replace",
                start_new_session=True,
            )
        except Exception as exc:  # noqa: BLE001
            self.event(f"ошибка запуска: {exc}")
            self.busy = False
            self.run_kind = None
            self.proc = None
            return
        self.status.set("работает...")
        threading.Thread(target=self._reader, args=(self.proc,),
                         daemon=True).start()

    def _reader(self, proc):
        try:
            for line in proc.stdout:
                self.q.put(("log", line.rstrip("\n")))
        finally:
            proc.wait()
            self.q.put(("done", None))

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._log_raw(payload)
                    self.event(humanize(payload))
                elif kind == "done":
                    self._finished()
                elif kind == "fastscan":
                    self._merge_fastscan(payload)
                elif kind == "fastscan_done":
                    self.busy = False
                elif kind == "console":
                    self._console_append(payload)
                    self._log_raw(payload)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _finished(self):
        self.proc = None
        self.busy = False
        self.status.set("готов")
        path = None
        if self.run_kind == "engine" and self.last_outdir:
            path = os.path.join(self.last_outdir, "results.json")
        elif self.pending_reload:
            path = self.pending_reload
            self.pending_reload = None
        if path and os.path.exists(path):
            try:
                self.results = load_json(path)
                self.results_path = path
                self.render_all()
                self.event(f"Результаты загружены: {path}")
            except Exception as exc:  # noqa: BLE001
                self.event(f"Не удалось загрузить JSON: {exc}")
        self.event("Готово.")
        self.run_kind = None

    def stop(self):
        if not self.proc:
            return
        self.event("Остановка ...")
        try:
            os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass

    # ------------------------------------------------------------- fast scan
    def fast_scan(self):
        if self.busy or self.proc:
            self.event("⚠ Линейный режим: уже идёт процесс")
            return
        cidr = self.cidr_var.get().strip()
        if not cidr:
            messagebox.showwarning("Нужны данные", "Укажи CIDR для быстрого скана.")
            return
        ports = "22,80,443,3000,3001,8008,8080,8443,5555"
        if os.path.exists(FAST_RUST):
            cmd = [FAST_RUST, "--cidr", cidr, "--ports", ports]
        else:
            cmd = [sys.executable, FAST_PY, "--cidr", cidr, "--ports", ports]
        self.event("Быстрый скан: " + " ".join(cmd))
        self.busy = True
        self.run_kind = "fastscan"

        def worker():
            try:
                p = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=600)
                data = json.loads(p.stdout)
                self.q.put(("fastscan", data))
            except Exception as exc:  # noqa: BLE001
                self.q.put(("log", f"[gui] fastscan error: {exc}"))
            finally:
                self.q.put(("fastscan_done", None))

        threading.Thread(target=worker, daemon=True).start()

    def _merge_fastscan(self, data):
        by_ip = {h["ip"]: h for h in self.results.get("hosts", [])}
        for h in data.get("hosts", []):
            if h["ip"] in by_ip:
                by_ip[h["ip"]]["ports"] = h.get("ports", [])
            else:
                self.results.setdefault("hosts", []).append({
                    "ip": h["ip"], "hostname": "", "mac": "", "vendor": "",
                    "os": [], "ports": h.get("ports", []), "scripts": [],
                    "label": "", "geo": {"ip": h["ip"], "private": True},
                })
        self.render_all()
        self.event(f"Быстрый скан: найдено {len(data.get('hosts', []))} хостов")

    # ------------------------------------------------------------- analysis
    def open_link_analysis(self):
        host = self.selected
        if not host:
            messagebox.showwarning("Связи", "Сначала нажми на устройство в графе")
            return
        win = tk.Toplevel(self)
        win.title(f"Link Analysis — {host.get('ip')}")
        win.geometry("820x600")
        win.configure(bg=BG)
        c = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c.pack(fill="both", expand=True, padx=8, pady=8)
        nodes = []  # (x, y, kind, payload)

        def draw():
            c.delete("all")
            nodes.clear()
            w = c.winfo_width() or 780
            h = c.winfo_height() or 540
            round_rect(c, 6, 6, w - 6, h - 6, r=18, fill="#191926",
                       outline=BORDER)
            cx, cy = w / 2, h / 2
            c.create_oval(cx - 30, cy - 30, cx + 30, cy + 30,
                          fill=ACCENT, outline="")
            c.create_text(cx, cy, text=host.get("ip", "?"), fill="white",
                          font=("DejaVu Sans", 9, "bold"))
            links = []
            for p in host.get("ports", []):
                svc = " ".join(x for x in (p.get("name"), p.get("product")) if x)
                links.append((f"{p['port']}/{p.get('proto')} {svc}".strip(),
                              ACCENT2, "service", p))
            if host.get("vendor"):
                links.append((f"вендор: {host['vendor']}", GOLD, "info", None))
            if host.get("os"):
                links.append((f"ОС: {host['os'][0]}", "#a78bfa", "info", None))
            if host.get("label"):
                links.append((f"★ {host['label']}", GOLD, "info", None))
            geo = host.get("geo") or {}
            if geo.get("country"):
                links.append((f"гео: {geo['country']}", "#34d399", "info", None))
            for cve in host.get("cves", []):
                links.append((f"{cve.get('id')} ({cve.get('severity')})",
                              "#f87171", "cve", cve))
            n = max(len(links), 1)
            for i, (txt, color, kind, payload) in enumerate(links):
                ang = 2 * math.pi * i / n - math.pi / 2
                x = cx + (w * 0.34) * math.cos(ang)
                y = cy + (h * 0.32) * math.sin(ang)
                c.create_line(cx, cy, x, y, fill=BORDER)
                c.create_oval(x - 7, y - 7, x + 7, y + 7,
                              fill=color, outline="")
                c.create_text(x, y - 16, text=txt, fill=FG,
                              font=("DejaVu Sans", 8))
                nodes.append((x, y, kind, payload))
            if not links:
                c.create_text(cx, cy + 50, text="нет связей (пустой хост)",
                              fill=MUTED)
            c.create_text(w / 2, h - 16,
                          text="клик по красному узлу CVE → действия",
                          fill=MUTED, font=("DejaVu Sans", 8))

        def click(event):
            for x, y, kind, payload in nodes:
                if (event.x - x) ** 2 + (event.y - y) ** 2 <= 120:
                    if kind == "cve":
                        self.cve_menu(payload, event.x_root, event.y_root)
                    elif kind == "service":
                        self.event(f"Сервис {payload.get('port')}/"
                                   f"{payload.get('proto')} "
                                   f"{payload.get('name', '')}")
                    return

        c.bind("<Configure>", lambda e: draw())
        c.bind("<Button-1>", click)
        draw()

    def cve_menu(self, cve, x, y):
        cid = cve.get("id", "")
        menu = tk.Menu(self, tearoff=0, bg=PANEL2, fg=FG,
                       activebackground=ACCENT, activeforeground="white")
        menu.add_command(label=f"Копировать {cid}",
                         command=lambda: self._copy(cid))
        menu.add_command(
            label="Открыть NVD",
            command=lambda: webbrowser.open(
                f"https://nvd.nist.gov/vuln/detail/{cid}"))
        if cve.get("references"):
            menu.add_command(
                label="Открыть Exploit-DB",
                command=lambda: webbrowser.open(cve["references"][0]))
        menu.add_separator()
        menu.add_command(label=f"searchsploit {cid}",
                         command=lambda: self.run_linear(
                             ["searchsploit", cid], f"searchsploit {cid}"))
        menu.tk_popup(x, y)

    def open_map(self):
        win = tk.Toplevel(self)
        win.title("GeoIP Map (GeoJSON)")
        win.geometry("980x580")
        win.configure(bg=BG)
        state = {"path": MAP_GEOJSON if os.path.exists(MAP_GEOJSON) else None}
        c = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        markers = []

        def load():
            path = filedialog.askopenfilename(
                filetypes=[("GeoJSON", "*.geojson *.json"),
                           ("All", "*.*")])
            if path:
                state["path"] = path
                draw()

        def draw():
            c.delete("all")
            markers.clear()
            w = c.winfo_width() or 940
            h = c.winfo_height() or 500
            for lon in range(-180, 181, 30):
                x = (lon + 180) / 360 * w
                c.create_line(x, 0, x, h, fill=BORDER)
            for lat in range(-90, 91, 30):
                y = (90 - lat) / 180 * h
                c.create_line(0, y, w, y, fill=BORDER)
            if state["path"]:
                try:
                    data = load_json(state["path"])
                    for feat in data.get("features", []):
                        geom = feat.get("geometry") or {}
                        gtype = geom.get("type")
                        coords = geom.get("coordinates") or []
                        if gtype == "Polygon":
                            polys = [coords]
                        elif gtype == "MultiPolygon":
                            polys = coords
                        elif gtype == "LineString":
                            polys = [[coords]]
                        else:
                            continue
                        for poly in polys:
                            for ring in poly:
                                pts = []
                                for lon, lat in ring:
                                    pts += [(lon + 180) / 360 * w,
                                            (90 - lat) / 180 * h]
                                if len(pts) >= 4:
                                    c.create_polygon(pts, fill="",
                                                     outline="#4c4c6a")
                except Exception as exc:  # noqa: BLE001
                    c.create_text(w / 2, 18, text=f"GeoJSON: {exc}",
                                  fill="#f87171")
            for host in self.results.get("hosts", []):
                geo = host.get("geo") or {}
                lat, lon = geo.get("lat"), geo.get("lon")
                if lat is None or lon is None:
                    continue
                x = (lon + 180) / 360 * w
                y = (90 - lat) / 180 * h
                c.create_oval(x - 5, y - 5, x + 5, y + 5, fill=GOLD,
                              outline="")
                c.create_text(x, y - 12, text=host.get("ip"), fill=FG,
                              font=("DejaVu Sans", 7))
                markers.append((x, y, host))
            if not markers:
                c.create_text(w / 2, 24,
                              text="нет публичных IP с координатами — "
                                   "загрузи GeoJSON и запусти с --geo",
                              fill=MUTED, font=("DejaVu Sans", 9))
            c.create_text(w / 2, h - 20,
                          text="эквирект. проекция • "
                               "загрузи map.geojson для контуров",
                          fill=MUTED, font=("DejaVu Sans", 7))

        def click(event):
            for x, y, host in markers:
                if (event.x - x) ** 2 + (event.y - y) ** 2 <= 100:
                    self.show_host(host)
                    return

        c.bind("<Configure>", lambda e: draw())
        c.bind("<Button-1>", click)

        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=8, pady=6)
        self._btn(bar, "Загрузить GeoJSON", load).pack(side="left")
        self._btn(bar, "Закрыть", win.destroy).pack(side="right")

        draw()

    def open_donut(self):
        hosts = self.results.get("hosts", [])
        win = tk.Toplevel(self)
        win.title("Распределение устройств")
        win.geometry("560x420")
        win.configure(bg=BG)
        c = tk.Canvas(win, bg=PANEL, highlightthickness=0)
        c.pack(fill="both", expand=True, padx=8, pady=8)

        def category(host):
            ports = host.get("ports", [])
            if not ports:
                return "без портов"
            if any(str(p.get("port")) in WEB_PORTS
                   or p.get("name") in ("http", "https") for p in ports):
                return "веб"
            return "прочее"

        counts = {}
        for host in hosts:
            cat = category(host)
            counts[cat] = counts.get(cat, 0) + 1
        total = sum(counts.values()) or 1

        def draw():
            c.delete("all")
            w = c.winfo_width() or 540
            h = c.winfo_height() or 400
            cx, cy = w * 0.36, h * 0.5
            r = min(w, h) * 0.30
            colors = [ACCENT2, MUTED, ACCENT, GOLD, "#34d399"]
            start = 90.0
            for i, (label, n) in enumerate(counts.items()):
                extent = -360.0 * n / total
                c.create_arc(cx - r, cy - r, cx + r, cy + r,
                             start=start, extent=extent,
                             fill=colors[i % len(colors)], outline=BG)
                start += extent
            c.create_oval(cx - r * 0.55, cy - r * 0.55,
                          cx + r * 0.55, cy + r * 0.55,
                          fill=PANEL, outline="")
            c.create_text(cx, cy, text=str(total), fill=FG,
                          font=("TkDefaultFont", 16, "bold"))
            c.create_text(cx, cy + 16, text="устройств", fill=MUTED,
                          font=("TkDefaultFont", 8))
            ly = 40
            for i, (label, n) in enumerate(counts.items()):
                color = colors[i % len(colors)]
                c.create_rectangle(20, ly, 36, ly + 12, fill=color, outline="")
                c.create_text(44, ly + 6, anchor="w", text=f"{label}: {n}",
                              fill=FG, font=("TkDefaultFont", 9))
                ly += 22

        c.bind("<Configure>", lambda e: draw())
        draw()

    def open_pipeline(self, execute=False):
        hosts = self.results.get("hosts", [])
        if not hosts:
            self.event("Нет данных для конвейера — сначала скан или загрузи JSON")
            return
        path = os.path.join(HERE, "pipeline_input.json")
        write_json(path, {"hosts": hosts})
        cmd = [sys.executable, PIPELINE, "--results", path]
        cmd.append("--execute" if execute else "--plan")
        self.run_linear(cmd, "Конвейер: " +
                        ("выполнение" if execute else "план"))

    def open_orchestrator(self, execute=False):
        hosts = self.results.get("hosts", [])
        if not hosts:
            self.event("Нет данных — сначала скан или загрузи JSON")
            return
        path = os.path.join(HERE, "pipeline_input.json")
        write_json(path, {"hosts": hosts})
        cmd = [sys.executable, ORCH, "--from-results", path]
        if self.chain:
            cmd += ["--chain", ",".join(self.chain)]
        cmd.append("--run" if execute else "--plan")
        self.run_linear(cmd, "Оркестратор: " +
                        ("запуск" if execute else "план"))

    def install_deps(self):
        if self.busy or self.proc:
            self.event("⚠ Линейный режим: уже идёт процесс")
            return
        try:
            p = subprocess.run([sys.executable, DEPS, "--list"],
                               capture_output=True, text=True, timeout=60)
            data = json.loads(p.stdout)
        except Exception as exc:  # noqa: BLE001
            self.event(f"deps: {exc}")
            return
        missing = data.get("missing", [])
        if not missing:
            self.event("Все инструменты на месте ✓")
            return
        self.event("Не хватает: " + ", ".join(missing))
        if not messagebox.askyesno(
                "Установка зависимостей",
                "Установить недостающие?\n\n" + ", ".join(missing)):
            return
        if os.geteuid() != 0:
            self.event("⚠ Нужен root для apt. Запусти дашборд через sudo.")
            return
        self.run_linear([sys.executable, DEPS, "--install", "--yes"],
                        "Установка зависимостей")

    def toggle_alpha(self):
        self._alpha_on = not self._alpha_on
        try:
            self.attributes("-alpha", 0.95 if self._alpha_on else 1.0)
        except tk.TclError:
            pass
        self.event("Прозрачность: " + ("вкл" if self._alpha_on else "выкл"))

    def _current_results_path(self):
        if self.results_path and os.path.exists(self.results_path):
            return self.results_path
        path = os.path.join(HERE, "pipeline_input.json")
        write_json(path, {"hosts": self.results.get("hosts", [])})
        return path

    def export_report(self):
        if not self.results.get("hosts"):
            self.event("Нет данных для отчёта")
            return
        path = self._current_results_path()
        outdir = os.path.join(
            HERE, f"report_{dt.datetime.now():%Y%m%d_%H%M%S}")
        self.run_linear([sys.executable, REPORT, "--results", path,
                         "--out", outdir, "--format", "both"],
                        "Экспорт отчёта (md + html)")

    def enrich_cves(self):
        if not self.results.get("hosts"):
            self.event("Нет данных для CVE-обогащения")
            return
        path = self._current_results_path()
        out = os.path.join(
            HERE, f"enriched_{dt.datetime.now():%Y%m%d_%H%M%S}.json")
        self.pending_reload = out
        self.run_linear([sys.executable, ENRICH, "--results", path,
                         "--out", out],
                        "CVE-обогащение (searchsploit)")

    def open_chain_builder(self):
        win = tk.Toplevel(self)
        win.title("Цепочки задач")
        win.geometry("760x500")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        left = tk.Frame(win, bg=BG)
        left.pack(side="left", fill="both", expand=True, padx=(10, 4), pady=10)
        right = tk.Frame(win, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(4, 10), pady=10)

        tk.Label(left, text="Доступные задачи (готовые)", bg=BG,
                 fg=MUTED).pack(anchor="w")
        avail = tk.Listbox(left, bg=PANEL, fg=FG, activestyle="none",
                           exportselection=False)
        for tid in chain_mod.ORDER:
            avail.insert("end", f"{tid} — {chain_mod.TASKS[tid]['label']}")
        avail.pack(fill="both", expand=True, pady=4)

        tk.Label(right, text="Цепочка (порядок важен)", bg=BG,
                 fg=MUTED).pack(anchor="w")
        chosen = tk.Listbox(right, bg=PANEL, fg=FG, activestyle="none",
                            exportselection=False)
        for tid in self.chain:
            chosen.insert("end", tid)
        chosen.pack(fill="both", expand=True, pady=4)

        def refresh():
            chosen.delete(0, "end")
            for tid in self.chain:
                chosen.insert("end", tid)

        def add():
            sel = avail.curselection()
            if not sel:
                return
            tid = chain_mod.ORDER[sel[0]]
            if tid in self.chain:
                return
            self.chain.append(tid)
            refresh()

        def remove():
            sel = chosen.curselection()
            if not sel:
                return
            self.chain.pop(sel[0])
            refresh()

        def move(delta):
            sel = chosen.curselection()
            if not sel:
                return
            i = sel[0]
            j = i + delta
            if 0 <= j < len(self.chain):
                self.chain[i], self.chain[j] = self.chain[j], self.chain[i]
                refresh()
                chosen.selection_set(j)

        def apply_chain():
            errors = chain_mod.validate(self.chain)
            if errors:
                messagebox.showwarning("Цепочка", "\n".join(errors))
                return
            self.event("Цепочка: " + ", ".join(self.chain))
            win.destroy()

        def run_chain():
            errors = chain_mod.validate(self.chain)
            if errors:
                messagebox.showwarning("Цепочка", "\n".join(errors))
                return
            win.destroy()
            self.open_orchestrator(False)

        row1 = tk.Frame(left, bg=BG)
        row1.pack(fill="x")
        self._btn(row1, "Добавить →", add).pack(side="left", padx=2)
        self._btn(row1, "← Убрать", remove).pack(side="left", padx=2)

        row2 = tk.Frame(right, bg=BG)
        row2.pack(fill="x")
        self._btn(row2, "↑", lambda: move(-1)).pack(side="left", padx=2)
        self._btn(row2, "↓", lambda: move(1)).pack(side="left", padx=2)
        self._btn(row2, "Применить", apply_chain).pack(side="left", padx=2)
        self._btn(row2, "Выполнить (план)", run_chain).pack(side="left", padx=2)

        tk.Label(win, text="nuclei требует web. «Выполнить» запускает "
                           "оркестратор с --chain (по плану).",
                 bg=BG, fg=MUTED).pack(side="bottom", pady=6)

    def open_wifi(self):
        win = tk.Toplevel(self)
        win.title("Wi-Fi модуль (своя точка)")
        win.geometry("780x430")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        iface_var = tk.StringVar(value=self.iface_var.get() or "wlan0")
        bssid_var = tk.StringVar()
        pcap_var = tk.StringVar(value="capture.pcapng")
        hash_var = tk.StringVar(value="hash.hc22000")
        dur_var = tk.StringVar(value="60")
        mon_var = tk.StringVar()

        form = tk.Frame(win, bg=BG)
        form.pack(fill="x", padx=10, pady=8)
        for i, (label, var) in enumerate((
            ("Интерфейс", iface_var),
            ("BSSID (своя точка)", bssid_var),
            ("pcap out", pcap_var),
            ("hash 22000", hash_var),
            ("длительность, сек", dur_var),
            ("mon iface (для OFF)", mon_var),
        )):
            tk.Label(form, text=label, bg=BG, fg=MUTED,
                     anchor="w").grid(row=i, column=0, sticky="w", pady=2)
            tk.Entry(form, textvariable=var, bg=PANEL2, fg=FG,
                     insertbackground=FG, width=44).grid(
                row=i, column=1, sticky="w", padx=6, pady=2)

        def run(args, note):
            self.run_linear([sys.executable, WIFI] + args, note)

        def stop_monitor():
            mon = mon_var.get().strip() or (iface_var.get().strip() + "mon")
            run(["--stop-monitor", "--iface", mon],
                "Wi-Fi: монитор OFF (вернуть карту)")

        row1 = tk.Frame(win, bg=BG)
        row1.pack(fill="x", padx=10, pady=6)
        self._btn(row1, "Проверка",
                  lambda: run(["--check"], "Wi-Fi: проверка")).pack(
            side="left", padx=3)
        self._btn(row1, "Скан AP",
                  lambda: run(["--scan", "--iface", iface_var.get()],
                              "Wi-Fi: скан AP")).pack(side="left", padx=3)
        self._btn(row1, "WPS",
                  lambda: run(["--wps", "--iface", iface_var.get()],
                              "Wi-Fi: WPS")).pack(side="left", padx=3)
        self._btn(row1, "Захват",
                  lambda: run(["--capture", "--iface", iface_var.get(),
                               "--bssid", bssid_var.get(),
                               "--out", pcap_var.get(),
                               "--duration", dur_var.get()],
                              "Wi-Fi: захват")).pack(side="left", padx=3)

        row2 = tk.Frame(win, bg=BG)
        row2.pack(fill="x", padx=10, pady=6)
        self._btn(row2, "22000",
                  lambda: run(["--convert", "--pcap", pcap_var.get(),
                               "--hash", hash_var.get()],
                              "Wi-Fi: конвертация")).pack(side="left", padx=3)
        self._btn(row2, "hashcat plan",
                  lambda: run(["--plan", "--hash", hash_var.get()],
                              "Wi-Fi: план")).pack(side="left", padx=3)
        self._btn(row2, "Маска 8 цифр",
                  lambda: run(["--mask-crack", "--hash", hash_var.get(),
                               "--mask-digits", "8"],
                              "Wi-Fi: маска 8 цифр")).pack(side="left", padx=3)
        self._btn(row2, "Пайплайн 8 цифр",
                  lambda: run(["--pipeline", "--iface", iface_var.get(),
                               "--bssid", bssid_var.get(),
                               "--out", pcap_var.get(),
                               "--hash", hash_var.get(),
                               "--duration", dur_var.get(),
                               "--mask-digits", "8"],
                              "Wi-Fi: захват → 22000 → маска 8")).pack(
            side="left", padx=3)

        row3 = tk.Frame(win, bg=BG)
        row3.pack(fill="x", padx=10, pady=6)
        self._btn(row3, "Монитор ON",
                  lambda: run(["--monitor", "--iface", iface_var.get()],
                              "Wi-Fi: монитор ON")).pack(side="left", padx=3)
        self._btn(row3, "Монитор OFF (вернуть карту)",
                  stop_monitor).pack(side="left", padx=3)

        tk.Label(win, text="Захват разрешён только для BSSID из "
                           "wifi_scope.json (только своя точка). "
                           "Мониторинг-режим: airmon-ng start <iface>.",
                 bg=BG, fg=MUTED, wraplength=740,
                 justify="left").pack(side="bottom", pady=8)

    def open_auto(self):
        host = self.selected
        if not host:
            messagebox.showwarning("Авто-команды",
                                   "Сначала нажми на устройство в графе")
            return
        win = tk.Toplevel(self)
        win.title(f"Авто-команды — {host.get('ip')}")
        win.geometry("680x360")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        tk.Label(win, text=f"{host.get('ip')}  {host.get('vendor', '')}  "
                           f"{host.get('label', '')}",
                 bg=BG, fg=FG, anchor="w").pack(fill="x", padx=10, pady=6)
        actions = sa.applicable(host)
        tk.Label(win, text="Готовые действия по открытым портам:",
                 bg=BG, fg=MUTED, anchor="w").pack(fill="x", padx=10)
        body = tk.Frame(win, bg=BG)
        body.pack(fill="both", expand=True, padx=10, pady=6)

        def run(action):
            meta = sa.CATALOG.get(action, {})
            needs = {str(x) for x in meta.get("needs", set())}
            port = None
            for p in host.get("ports", []):
                if str(p.get("port")) in needs:
                    port = p.get("port")
                    break
            cmd = [sys.executable, SERVICE, "--action", action,
                   "--host", host["ip"]]
            if port:
                cmd += ["--port", str(port)]
            self.run_linear(cmd, f"Авто: {action} → {host['ip']}")

        if not actions:
            tk.Label(body, text="нет подходящих действий "
                                "(нет открытых сервисов)",
                     bg=BG, fg=MUTED).pack(anchor="w")
        for i, action in enumerate(actions):
            meta = sa.CATALOG.get(action, {})
            self._btn(body, meta.get("label", action),
                      lambda a=action: run(a)).grid(
                row=i // 3, column=i % 3, sticky="w", padx=4, pady=4)

    def open_mitm(self):
        win = tk.Toplevel(self)
        win.title("MITM / DNS (bettercap)")
        win.geometry("780x450")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        iface_var = tk.StringVar(value=self.iface_var.get() or "wlan1")
        victim_var = tk.StringVar(value=self.victim_var.get())
        gw_var = tk.StringVar(value=self.gw_var.get())
        domains_var = tk.StringVar()
        addr_var = tk.StringVar()
        dur_var = tk.StringVar(value="60")

        form = tk.Frame(win, bg=BG)
        form.pack(fill="x", padx=10, pady=8)
        for i, (label, var) in enumerate((
            ("Интерфейс", iface_var),
            ("Victim", victim_var),
            ("Gateway", gw_var),
            ("Домены (через запятую)", domains_var),
            ("Адрес подмены", addr_var),
            ("Длительность, сек", dur_var),
        )):
            tk.Label(form, text=label, bg=BG, fg=MUTED,
                     anchor="w").grid(row=i, column=0, sticky="w", pady=2)
            tk.Entry(form, textvariable=var, bg=PANEL2, fg=FG,
                     insertbackground=FG, width=44).grid(
                row=i, column=1, sticky="w", padx=6, pady=2)

        def run(args, note):
            self.run_linear([sys.executable, MITM] + args, note)

        row = tk.Frame(win, bg=BG)
        row.pack(fill="x", padx=10, pady=6)
        self._btn(row, "ARP (план)",
                  lambda: run(["--arp", "--iface", iface_var.get(),
                               "--victim", victim_var.get(),
                               "--gateway", gw_var.get(),
                               "--duration", dur_var.get(), "--dry-run"],
                              "MITM ARP: план")).pack(side="left", padx=3)
        self._btn(row, "ARP (запуск)",
                  lambda: run(["--arp", "--iface", iface_var.get(),
                               "--victim", victim_var.get(),
                               "--gateway", gw_var.get(),
                               "--duration", dur_var.get()],
                              "MITM ARP")).pack(side="left", padx=3)
        self._btn(row, "DNS (план)",
                  lambda: run(["--dns", "--iface", iface_var.get(),
                               "--domains", domains_var.get(),
                               "--address", addr_var.get(),
                               "--duration", dur_var.get(), "--dry-run"],
                              "MITM DNS: план")).pack(side="left", padx=3)
        self._btn(row, "DNS (запуск)",
                  lambda: run(["--dns", "--iface", iface_var.get(),
                               "--domains", domains_var.get(),
                               "--address", addr_var.get(),
                               "--duration", dur_var.get()],
                              "MITM DNS")).pack(side="left", padx=3)

        tk.Label(win, text="Только свои устройства! MITM нарушает связность; "
                           "сначала «план», запуск — на короткую длительность.",
                 bg=BG, fg=MUTED, wraplength=740,
                 justify="left").pack(side="bottom", pady=8)

    def open_menu(self):
        win = tk.Toplevel(self)
        win.title("Меню — все действия")
        win.geometry("580x700")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        canvas = tk.Canvas(win, bg=BG, highlightthickness=0)
        scroll = tk.Scrollbar(win, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=BG)
        inner.bind("<Configure>",
                   lambda e: canvas.configure(
                       scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw", width=540)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True, padx=8, pady=8)
        scroll.pack(side="right", fill="y", pady=8)

        def section(title):
            tk.Label(inner, text=title, bg=BG, fg=MUTED,
                     anchor="w").pack(fill="x", pady=(12, 4))
            grid = tk.Frame(inner, bg=BG)
            grid.pack(fill="x")
            return grid

        def add(grid, row, col, label, cmd):
            self._btn(grid, label, cmd).grid(
                row=row, column=col, sticky="w", padx=3, pady=3)

        grid = section("Скан")
        add(grid, 0, 0, "Запуск", self.start)
        add(grid, 0, 1, "Стоп", self.stop)
        add(grid, 1, 0, "Быстрый скан", self.fast_scan)
        add(grid, 1, 1, "Загрузить JSON", self.load_json)

        grid = section("Цель MITM")
        tk.Label(grid, text="victim", bg=BG, fg=MUTED).grid(
            row=0, column=0, sticky="w", padx=3)
        self._entry(grid, self.victim_var, 18).grid(
            row=0, column=1, sticky="w", padx=3, pady=3)
        tk.Label(grid, text="gw", bg=BG, fg=MUTED).grid(
            row=0, column=2, sticky="w", padx=3)
        self._entry(grid, self.gw_var, 18).grid(
            row=0, column=3, sticky="w", padx=3, pady=3)

        grid = section("Настройки")
        add(grid, 0, 0, "Плагины", self.open_plugins)
        add(grid, 0, 1, "Цепочки", self.open_chain_builder)
        add(grid, 1, 0, "Прозрачность", self.toggle_alpha)
        add(grid, 1, 1, "Докрутить тулзы", self.install_deps)
        add(grid, 2, 0, "Тулзы (check)", self.preflight)
        add(grid, 2, 1, "Логи", self.open_logs)

        grid = section("Анализ")
        add(grid, 0, 0, "Связи (link)", self.open_link_analysis)
        add(grid, 0, 1, "Карта (GeoIP)", self.open_map)
        add(grid, 1, 0, "Пончик", self.open_donut)
        add(grid, 1, 1, "Оркестратор",
            lambda: self.open_orchestrator(False))
        add(grid, 2, 0, "Конвейер: план",
            lambda: self.open_pipeline(False))
        add(grid, 2, 1, "Конвейер: выполнить",
            lambda: self.open_pipeline(True))

        grid = section("Действия")
        add(grid, 0, 0, "Авто (по узлу)", self.open_auto)
        add(grid, 0, 1, "MITM", self.open_mitm)
        add(grid, 1, 0, "Wi-Fi", self.open_wifi)
        add(grid, 1, 1, "Отчёт", self.export_report)
        add(grid, 2, 0, "CVE", self.enrich_cves)

        self._btn(inner, "Закрыть", win.destroy, accent=True).pack(pady=14)


    def open_palette(self):
        win = tk.Toplevel(self)
        win.title("Палитра команд (Ctrl+K)")
        win.geometry("560x460")
        win.configure(bg=BG)
        win.option_add("*Font", ("DejaVu Sans", 10))

        var = tk.StringVar()
        entry = tk.Entry(win, textvariable=var, bg=PANEL2, fg=FG,
                         insertbackground=FG, relief="flat",
                         highlightthickness=1, highlightbackground=BORDER)
        entry.pack(fill="x", padx=10, pady=10)
        lb = tk.Listbox(win, bg=PANEL, fg=FG, activestyle="none",
                        exportselection=False)
        lb.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        actions = [
            ("Запуск скана", self.start),
            ("Стоп", self.stop),
            ("Быстрый скан", self.fast_scan),
            ("Загрузить JSON", self.load_json),
            ("Плагины", self.open_plugins),
            ("Цепочки", self.open_chain_builder),
            ("Оркестратор", lambda: self.open_orchestrator(False)),
            ("Конвейер: план", lambda: self.open_pipeline(False)),
            ("Конвейер: выполнить", lambda: self.open_pipeline(True)),
            ("Граф (визуализация)", self.open_graph),
            ("Связи (link)", self.open_link_analysis),
            ("Карта (GeoIP)", self.open_map),
            ("Пончик", self.open_donut),
            ("Графики", self.open_charts),
            ("Логи (справа)", self.open_float_logs),
            ("Авто (по узлу)", self.open_auto),
            ("MITM", self.open_mitm),
            ("Wi-Fi", self.open_wifi),
            ("Отчёт", self.export_report),
            ("CVE", self.enrich_cves),
            ("Докрутить тулзы", self.install_deps),
            ("Прозрачность", self.toggle_alpha),
            ("Сохранить лог", self.save_log),
            ("Очистить лог", self.clear_log),
        ]
        filtered = actions

        def refresh(*_):
            nonlocal filtered
            query = var.get().lower()
            filtered = [a for a in actions if query in a[0].lower()]
            lb.delete(0, "end")
            for label, _func in filtered:
                lb.insert("end", label)
            if filtered:
                lb.selection_set(0)

        def run_selected(event=None):
            selection = lb.curselection()
            if selection:
                filtered[selection[0]][1]()
            win.destroy()

        var.trace_add("write", refresh)
        entry.bind("<Return>", run_selected)
        lb.bind("<Double-Button-1>", run_selected)
        lb.bind("<Return>", run_selected)
        win.bind("<Escape>", lambda e: win.destroy())
        refresh()
        entry.focus_set()

    def open_charts(self):
        win = tk.Toplevel(self)
        win.title("Графики")
        win.geometry("980x650")
        win.configure(bg=BG)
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


def list_ifaces():
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:  # noqa: BLE001
        out = ""
    ifaces = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            name = parts[1].split("@")[0]
            if name not in ifaces:
                ifaces.append(name)
    return ifaces or ["wlan0"]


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


def main():
    Dashboard().mainloop()


if __name__ == "__main__":
    main()
