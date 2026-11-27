#!/usr/bin/env python3
"""report.py — export a findings report (Markdown + HTML).

usage:
    python3 report.py --results run/results.json --out report --format both
"""
import argparse
import datetime as dt
import html
import json
import os

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

RECOMMENDATIONS = {
    "http": "Ограничить доступ к веб-интерфейсу, включить HTTPS, обновить ПО.",
    "https": "Проверить TLS-политику, отключить слабые шифры, обновить.",
    "ssh": "Отключить парольный вход, использовать ключи, ограничить по IP.",
    "smb": "Отключить SMBv1, ограничить доступ, обновить сервер.",
    "microsoft-ds": "Отключить SMB, если не нужен; обновить и ограничить доступ.",
    "domain": "Ограничить рекурсивные запросы, обновить dnsmasq/BIND.",
    "telnet": "Отключить telnet, использовать SSH.",
    "ftp": "Отключить FTP, использовать SFTP/FTPS.",
    "mysql": "Ограничить доступ к БД, обновить, не слушать наружу.",
    "redis": "Закрыть Redis от сети, включить auth.",
}


def now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_cves(hosts):
    out = []
    for host in hosts:
        for cve in host.get("cves", []):
            item = dict(cve)
            item.setdefault("host", host.get("ip", ""))
            out.append(item)
    return out


def severity_counts(hosts):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for cve in find_cves(hosts):
        sev = cve.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def recommendations(host):
    recs = set()
    for port in host.get("ports", []):
        for key in (port.get("name"), str(port.get("port"))):
            if key and key in RECOMMENDATIONS:
                recs.add(RECOMMENDATIONS[key])
    return sorted(recs)


def build_markdown(data, generated=None):
    hosts = data.get("hosts", [])
    cves = find_cves(hosts)
    counts = severity_counts(hosts)
    total_ports = sum(len(h.get("ports", [])) for h in hosts)

    lines = [
        "# LAN Recon Report",
        "",
        f"- generated: {generated or now()}",
        f"- hosts: {len(hosts)}",
        f"- open ports: {total_ports}",
        f"- findings: {len(cves)}",
        "",
        "## Сводка по severity",
        "",
    ]
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- **{sev.upper()}**: {counts.get(sev, 0)}")
    lines.append("")

    if cves:
        lines += ["## CVE / находки", ""]
        for cve in sorted(cves, key=lambda c: -SEVERITY_ORDER.get(
                c.get("severity", "info"), 0)):
            lines.append(
                f"- `[{cve.get('severity', 'info').upper()}] "
                f"{cve.get('id')}` ({cve.get('status', 'potential')})"
                f" — {cve.get('host')}:{cve.get('port')} "
                f"— {cve.get('description', '')}")
            if cve.get("reproduction"):
                lines.append(
                    f"  - воспроизведение: {cve['reproduction']}")
        lines.append("")

    try:
        import attack_map
        attack_rows = []
        for host in hosts:
            for item in attack_map.for_host(host):
                attack_rows.append(
                    f"- {host.get('ip')}: {item['tactic']} — "
                    f"{item['technique']} {item['name']}")
        if attack_rows:
            lines += ["## MITRE ATT&CK", ""] + sorted(set(attack_rows))
            lines.append("")
    except Exception:
        pass

    lines += ["## Хосты", ""]
    for host in hosts:
        title = f"### {host.get('ip')}"
        if host.get("hostname"):
            title += f" ({host['hostname']})"
        lines.append(title)
        if host.get("label"):
            lines.append(f"- моё устройство: {host['label']}")
        if host.get("vendor"):
            lines.append(f"- вендор: {host['vendor']}")
        if host.get("ports"):
            lines.append("- порты:")
            for port in host["ports"]:
                svc = " ".join(x for x in (port.get("name"),
                                           port.get("product"),
                                           port.get("version")) if x)
                lines.append(f"  - `{port.get('port')}/{port.get('proto')}` {svc}")
        else:
            lines.append("- порты: нет открытых")
        for rec in recommendations(host):
            lines.append(f"- рекомендация: {rec}")
        lines.append("")

    return "\n".join(lines)


def build_html(data, generated=None):
    hosts = data.get("hosts", [])
    cves = find_cves(hosts)
    counts = severity_counts(hosts)
    esc = html.escape
    colors = {"critical": "#b91c1c", "high": "#dc2626",
              "medium": "#d97706", "low": "#2563eb", "info": "#6b7280"}

    rows = []
    for cve in cves:
        sev = cve.get("severity", "info")
        desc = str(cve.get("description", ""))
        if cve.get("reproduction"):
            desc += f" — repro: {cve['reproduction']}"
        rows.append(
            f"<tr><td><span class='sev' style='background:{colors.get(sev, '#6b7280')}'>"
            f"{esc(sev.upper())}</span></td>"
            f"<td>{esc(str(cve.get('id', '')))}</td>"
            f"<td>{esc(str(cve.get('status', 'potential')))}</td>"
            f"<td>{esc(str(cve.get('host', '')))}:{esc(str(cve.get('port', '')))}</td>"
            f"<td>{esc(desc)}</td></tr>")

    host_blocks = []
    for host in hosts:
        ports = "".join(
            f"<li><code>{esc(str(p.get('port')))}/{esc(str(p.get('proto')))}</code> "
            f"{esc(' '.join(x for x in (p.get('name'), p.get('product'), p.get('version')) if x))}</li>"
            for p in host.get("ports", []))
        recs = "".join(f"<li>{esc(r)}</li>" for r in recommendations(host))
        host_blocks.append(
            f"<section><h2>{esc(str(host.get('ip')))}"
            f"{('(' + esc(host['hostname']) + ')') if host.get('hostname') else ''}"
            f"</h2>"
            f"<p class='muted'>{esc(host.get('vendor', ''))} "
            f"{('• ' + esc(host['label'])) if host.get('label') else ''}</p>"
            f"<ul>{ports or '<li>нет открытых портов</li>'}</ul>"
            f"{('<ul class=rec>' + recs + '</ul>') if recs else ''}</section>")

    attack_rows = []
    try:
        import attack_map
        for host in hosts:
            for item in attack_map.for_host(host):
                attack_rows.append(
                    f"<tr><td>{esc(str(host.get('ip')))}</td>"
                    f"<td>{esc(item['tactic'])}</td>"
                    f"<td>{esc(item['technique'])}</td>"
                    f"<td>{esc(item['name'])}</td></tr>")
    except Exception:
        pass
    attack_section = (
        "<h2>MITRE ATT&CK</h2>"
        "<table><tr><th>host</th><th>tactic</th><th>technique</th>"
        "<th>name</th></tr>"
        + "".join(sorted(set(attack_rows))) + "</table>") if attack_rows else ""

    summary = "".join(
        f"<span class='sev' style='background:{colors[s]}'>{s.upper()}: "
        f"{counts.get(s, 0)}</span>" for s in ("critical", "high", "medium", "low", "info"))

    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>LAN Recon Report</title>
<style>
body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:24px;color:#111}}
h1{{margin:0 0 4px}} .muted{{color:#666;margin:2px 0 10px}}
.sev{{display:inline-block;color:#fff;padding:2px 8px;border-radius:10px;margin-right:6px;font-size:12px}}
table{{border-collapse:collapse;width:100%;margin:12px 0}}
td,th{{border-bottom:1px solid #e5e5e5;padding:6px;text-align:left;font-size:14px}}
section{{border:1px solid #eee;border-radius:10px;padding:10px 14px;margin:10px 0}}
code{{background:#f3f3f3;padding:1px 4px;border-radius:4px}}
.rec li{{color:#8a5a00}}
</style></head><body>
<h1>LAN Recon Report</h1>
<p class="muted">generated: {generated or now()} • hosts: {len(hosts)} • findings: {len(cves)}</p>
<div>{summary}</div>
<h2>CVE / находки</h2>
<table><tr><th>severity</th><th>CVE</th><th>status</th><th>target</th><th>description</th></tr>
{''.join(rows) or '<tr><td colspan=5>находок нет</td></tr>'}</table>
{attack_section}
<h2>Хосты</h2>
{''.join(host_blocks)}
</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--out", default="report")
    ap.add_argument("--format", choices=["md", "html", "both"], default="both")
    args = ap.parse_args()

    data = load(args.results)
    base = args.out[:-3] if args.out.lower().endswith(".md") else args.out
    if args.format in ("md", "both"):
        path = base + ".md"
        with open(path, "w", encoding="utf-8") as f:
            f.write(build_markdown(data))
        print(f"markdown -> {path}")
    if args.format in ("html", "both"):
        path = base + ".html"
        with open(path, "w", encoding="utf-8") as f:
            f.write(build_html(data))
        print(f"html -> {path}")


if __name__ == "__main__":
    main()
