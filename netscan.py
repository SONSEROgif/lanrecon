#!/usr/bin/env python3
"""netscan.py — Python fallback for rust/netscan.rs.

Modes:
    --mode discover --cidr 192.168.31.0/24
    --mode scan     --cidr 192.168.31.0/24 --ports 22,80,443
    --mode arp

Mirrors netscan.rs output JSON:
    discover: {"hosts":["ip",...]}
    scan:     {"hosts":[{"ip":"...","ports":[{"port":80,"proto":"tcp"}]}]}
    arp:      {"arp":[{"ip":"...","mac":"...","iface":"..."}]}
"""
import argparse
import concurrent.futures
import errno
import ipaddress
import json
import socket
import sys

DISCOVER_PORTS = [22, 80, 443, 445, 53, 3000, 8080]


def probe(ip, port, timeout):
    """True=open, False=refused(alive), None=timeout(unknown)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((ip, port))
        if rc == 0:
            return True
        if rc in (errno.ECONNREFUSED, errno.EHOSTUNREACH,
                  errno.ENETUNREACH, errno.EACCES):
            return False
        return None
    except socket.timeout:
        return None
    except OSError:
        return None
    finally:
        s.close()


def parse_ports(spec):
    out = []
    for part in spec.split(","):
        part = part.strip()
        if part:
            try:
                out.append(int(part))
            except ValueError:
                pass
    return out


def discover_hosts(cidr, timeout):
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(x) for x in net.hosts()]
    alive = []

    def check(ip):
        return any(probe(ip, p, timeout) is not None for p in DISCOVER_PORTS)

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for ip, ok in zip(ips, ex.map(check, ips)):
            if ok:
                alive.append(ip)
    return alive


def scan_hosts(cidr, ports, timeout):
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(x) for x in net.hosts()]
    rows = []

    def check(ip):
        open_ports = [p for p in ports if probe(ip, p, timeout) is True]
        return ip, open_ports

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for ip, open_ports in ex.map(check, ips):
            if open_ports:
                rows.append({"ip": ip,
                             "ports": [{"port": p, "proto": "tcp"}
                                       for p in open_ports]})
    return rows


def arp_table():
    rows = []
    try:
        with open("/proc/net/arp", "r", errors="ignore") as f:
            lines = f.readlines()[1:]
    except OSError:
        return rows
    for line in lines:
        cols = line.split()
        if len(cols) >= 6:
            rows.append({"ip": cols[0], "mac": cols[3], "iface": cols[5]})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["discover", "scan", "arp"],
                    default="scan")
    ap.add_argument("--cidr", default="192.168.1.0/24")
    ap.add_argument("--ports", default="22,80,443")
    ap.add_argument("--timeout-ms", type=int, default=400)
    args = ap.parse_args()
    timeout = args.timeout_ms / 1000.0

    if args.mode == "arp":
        print(json.dumps({"arp": arp_table()}, ensure_ascii=False))
        return
    if args.mode == "discover":
        print(json.dumps({"hosts": discover_hosts(args.cidr, timeout)},
                         ensure_ascii=False))
        return
    print(json.dumps({"hosts": scan_hosts(args.cidr, parse_ports(args.ports),
                                          timeout)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
