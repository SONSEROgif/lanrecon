#!/usr/bin/env python3
"""findings_db.py — SQLite findings store + scan diff.

usage:
    python3 findings_db.py --db findings.db --results run/results.json --record
    python3 findings_db.py --db findings.db --results run/results.json --diff
    python3 findings_db.py --db findings.db --show
"""
import argparse
import json
import sqlite3
import sys
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY,
  mac TEXT, vendor TEXT, hostname TEXT, label TEXT,
  first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS ports (
  host_ip TEXT, port TEXT, proto TEXT,
  name TEXT, product TEXT, version TEXT,
  first_seen TEXT, last_seen TEXT,
  PRIMARY KEY (host_ip, port, proto)
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started TEXT, outdir TEXT, hosts INTEGER, ports INTEGER
);
"""


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def connect(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def snapshot(conn):
    hosts = {row[0] for row in conn.execute("SELECT ip FROM hosts")}
    ports = {(ip, str(port), proto) for ip, port, proto
             in conn.execute("SELECT host_ip, port, proto FROM ports")}
    return hosts, ports


def _new_hosts(results):
    return {h["ip"] for h in results.get("hosts", []) if h.get("ip")}


def _new_ports(results):
    out = set()
    for host in results.get("hosts", []):
        for port in host.get("ports", []):
            out.add((host["ip"], str(port.get("port")),
                     port.get("proto", "tcp")))
    return out


def diff(conn, results):
    old_hosts, old_ports = snapshot(conn)
    new_hosts, new_ports = _new_hosts(results), _new_ports(results)
    return {
        "added_hosts": sorted(new_hosts - old_hosts),
        "removed_hosts": sorted(old_hosts - new_hosts),
        "added_ports": sorted(f"{ip}:{port}/{proto}"
                              for ip, port, proto in new_ports - old_ports),
        "removed_ports": sorted(f"{ip}:{port}/{proto}"
                                for ip, port, proto in old_ports - new_ports),
    }


def record(conn, results, outdir=""):
    ts = now()
    for host in results.get("hosts", []):
        ip = host.get("ip")
        if not ip:
            continue
        conn.execute(
            """INSERT INTO hosts(ip,mac,vendor,hostname,label,first_seen,last_seen)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET
                 mac=excluded.mac, vendor=excluded.vendor,
                 hostname=excluded.hostname, label=excluded.label,
                 last_seen=excluded.last_seen""",
            (ip, host.get("mac", ""), host.get("vendor", ""),
             host.get("hostname", ""), host.get("label", ""), ts, ts))
        for port in host.get("ports", []):
            conn.execute(
                """INSERT INTO ports(host_ip,port,proto,name,product,version,first_seen,last_seen)
                   VALUES(?,?,?,?,?,?,?,?)
                   ON CONFLICT(host_ip,port,proto) DO UPDATE SET
                     name=excluded.name, product=excluded.product,
                     version=excluded.version, last_seen=excluded.last_seen""",
                (ip, str(port.get("port")), port.get("proto", "tcp"),
                 port.get("name", ""), port.get("product", ""),
                 port.get("version", ""), ts, ts))
    total_ports = sum(len(h.get("ports", [])) for h in results.get("hosts", []))
    conn.execute("INSERT INTO runs(started,outdir,hosts,ports) VALUES(?,?,?,?)",
                 (ts, outdir, len(results.get("hosts", [])), total_ports))
    conn.commit()


def run_diff_and_record(db, results, outdir=""):
    conn = connect(db)
    try:
        result = diff(conn, results)
        record(conn, results, outdir)
        return result
    finally:
        conn.close()


def show(db):
    conn = connect(db)
    hosts = [dict(zip(("ip", "vendor", "label", "first_seen", "last_seen"), row))
             for row in conn.execute(
                 "SELECT ip, vendor, label, first_seen, last_seen FROM hosts ORDER BY ip")]
    ports = [dict(zip(("host_ip", "port", "proto", "name", "product", "version"), row))
             for row in conn.execute(
                 "SELECT host_ip, port, proto, name, product, version FROM ports ORDER BY host_ip, port")]
    runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    conn.close()
    return {"hosts": hosts, "ports": ports, "runs": runs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="findings.db")
    ap.add_argument("--results")
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()

    if args.show:
        print(json.dumps(show(args.db), ensure_ascii=False, indent=2))
        return
    if not args.results:
        ap.error("нужен --results")
    with open(args.results, encoding="utf-8") as f:
        results = json.load(f)
    if args.diff:
        conn = connect(args.db)
        try:
            print(json.dumps(diff(conn, results), ensure_ascii=False, indent=2))
        finally:
            conn.close()
    if args.record:
        diff_result = run_diff_and_record(args.db, results,
                                          args.results.rsplit("/", 1)[0])
        print(json.dumps({"recorded": True, "diff": diff_result},
                         ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
