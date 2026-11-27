// netscan.rs — native hot paths: discovery, TCP scan, ARP table (std only).
//
// Optimized: bounded worker pool (--threads) instead of one thread per host.
//
// build: rustc -O rust/netscan.rs -o rust/netscan
//
// usage:
//   ./netscan --mode discover --cidr 192.168.31.0/24 --threads 64
//   ./netscan --mode scan     --cidr 192.168.31.0/24 --ports 22,80,443
//   ./netscan --mode arp
//
// discovery: host is alive if any probed port is open OR refused
// scan:      reports open ports
// arp:       reads /proc/net/arp (Linux)

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const DISCOVER_PORTS: &[u16] = &[22, 80, 443, 445, 53, 3000, 8080];

fn parse_hosts(cidr: &str) -> Vec<IpAddr> {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return Vec::new();
    }
    let octets: Vec<u8> = parts[0]
        .split('.')
        .filter_map(|x| x.parse().ok())
        .collect();
    let bits: u32 = parts[1].parse().unwrap_or(32);
    if octets.len() != 4 || !(16..=32).contains(&bits) {
        return Vec::new();
    }
    let ip: u32 = ((octets[0] as u32) << 24)
        | ((octets[1] as u32) << 16)
        | ((octets[2] as u32) << 8)
        | (octets[3] as u32);
    if bits == 32 {
        return vec![IpAddr::from([
            (ip >> 24) as u8,
            (ip >> 16) as u8,
            (ip >> 8) as u8,
            ip as u8,
        ])];
    }
    let mask: u32 = !0u32 << (32 - bits);
    let net = ip & mask;
    let count: u32 = 1u32 << (32 - bits);
    let mut out = Vec::new();
    for i in 1..count {
        let v = net.wrapping_add(i);
        out.push(IpAddr::from([
            (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]));
    }
    out
}

fn parse_ports(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        if let Ok(p) = part.trim().parse::<u16>() {
            ports.push(p);
        }
    }
    ports
}

// Some(true)=open, Some(false)=refused(alive), None=timeout(unknown)
fn probe(ip: IpAddr, port: u16, timeout: Duration) -> Option<bool> {
    match TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(false),
        Err(_) => None,
    }
}

fn scan_parallel(hosts: Vec<IpAddr>, ports: Vec<u16>, timeout: Duration,
                 threads: usize, discover: bool) -> Vec<(String, Vec<u16>)> {
    let hosts = Arc::new(hosts);
    let ports = Arc::new(ports);
    let idx = Arc::new(AtomicUsize::new(0));
    let results: Arc<Mutex<Vec<(String, Vec<u16>)>>> =
        Arc::new(Mutex::new(Vec::new()));

    let mut handles = Vec::new();
    for _ in 0..threads.max(1) {
        let hosts = Arc::clone(&hosts);
        let ports = Arc::clone(&ports);
        let idx = Arc::clone(&idx);
        let results = Arc::clone(&results);
        handles.push(thread::spawn(move || loop {
            let i = idx.fetch_add(1, Ordering::Relaxed);
            if i >= hosts.len() {
                break;
            }
            let ip = hosts[i];
            let mut open = Vec::new();
            let mut alive = false;
            for &p in ports.iter() {
                match probe(ip, p, timeout) {
                    Some(true) => open.push(p),
                    Some(false) => {
                        if discover {
                            alive = true;
                        }
                    }
                    None => {}
                }
            }
            if (discover && (alive || !open.is_empty()))
                || (!discover && !open.is_empty())
            {
                results.lock().unwrap().push((ip.to_string(), open));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let mut out = results.lock().unwrap().clone();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = String::from("scan");
    let mut cidr = String::from("192.168.1.0/24");
    let mut ports_spec = String::from("22,80,443");
    let mut timeout_ms: u64 = 400;
    let mut threads: usize = 64;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--cidr" if i + 1 < args.len() => {
                cidr = args[i + 1].clone();
                i += 2;
            }
            "--ports" if i + 1 < args.len() => {
                ports_spec = args[i + 1].clone();
                i += 2;
            }
            "--timeout-ms" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse().unwrap_or(400);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().unwrap_or(64);
                i += 2;
            }
            _ => i += 1,
        }
    }

    if mode == "arp" {
        let text = fs::read_to_string("/proc/net/arp").unwrap_or_default();
        let mut rows: Vec<String> = Vec::new();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 {
                rows.push(format!(
                    "{{\"ip\":\"{}\",\"mac\":\"{}\",\"iface\":\"{}\"}}",
                    cols[0], cols[3], cols[5]
                ));
            }
        }
        println!("{{\"arp\":[{}]}}", rows.join(","));
        return;
    }

    let hosts = parse_hosts(&cidr);
    let timeout = Duration::from_millis(timeout_ms);

    if mode == "discover" {
        let rows = scan_parallel(hosts, DISCOVER_PORTS.to_vec(), timeout,
                                 threads, true);
        let ips: Vec<String> = rows.iter().map(|(ip, _)| format!("\"{}\"", ip))
            .collect();
        println!("{{\"hosts\":[{}]}}", ips.join(","));
        return;
    }

    let ports = parse_ports(&ports_spec);
    let rows = scan_parallel(hosts, ports, timeout, threads, false);
    let out: Vec<String> = rows
        .iter()
        .map(|(ip, open)| {
            let pj: Vec<String> = open
                .iter()
                .map(|p| format!("{{\"port\":{},\"proto\":\"tcp\"}}", p))
                .collect();
            format!("{{\"ip\":\"{}\",\"ports\":[{}]}}", ip, pj.join(","))
        })
        .collect();
    println!("{{\"hosts\":[{}]}}", out.join(","));
}
