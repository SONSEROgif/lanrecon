#!/usr/bin/env python3
"""fastscan.py — fast TCP connect scanner (Python fallback for fastscan.rs).

usage:
    python3 fastscan.py --cidr 192.168.31.0/24 --ports 22,80,443
    python3 fastscan.py --cidr 192.168.31.0/24 --ports 1-1024 --timeout 0.3

output (stdout): {"hosts":[{"ip":"...","ports":[{"port":22,"proto":"tcp"}]}]}
"""
import argparse
import concurrent.futures
import ipaddress
import json
import socket


def scan_host(ip, ports, timeout):
    open_ports = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, p)) == 0:
                open_ports.append(p)
        except OSError:
            pass
        finally:
            s.close()
    return ip, open_ports


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cidr", required=True)
    ap.add_argument("--ports",
                    default="22,80,443,3000,3001,8008,8080,8443,5555")
    ap.add_argument("--timeout", type=float, default=0.4)
    ap.add_argument("--workers", type=int, default=64)
    args = ap.parse_args()

    ports = parse_ports(args.ports)
    net = ipaddress.ip_network(args.cidr, strict=False)
    hosts = [str(ip) for ip in net.hosts()]

    results = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=args.workers) as ex:
        futs = [ex.submit(scan_host, ip, ports, args.timeout) for ip in hosts]
        for f in concurrent.futures.as_completed(futs):
            ip, op = f.result()
            if op:
                results.append({
                    "ip": ip,
                    "ports": [{"port": p, "proto": "tcp"} for p in op],
                })

    results.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
    print(json.dumps({"hosts": results}, ensure_ascii=False))


if __name__ == "__main__":
    main()
