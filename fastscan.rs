// fastscan.rs — fast TCP connect scanner (standard library only).
//
// NOTE: not compiled on this host (rustc absent). Build with:
//     rustc -O fastscan.rs -o fastscan
// Usage:
//     ./fastscan --cidr 192.168.31.0/24 --ports 22,80,443 --timeout-ms 400
// Output (stdout):
//     {"hosts":[{"ip":"192.168.31.1","ports":[{"port":80,"proto":"tcp"}]}]}
//
// Designed for /24-ish subnets; one thread per host.

use std::env;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut cidr = String::from("192.168.1.0/24");
    let mut ports_spec = String::from("22,80,443,3000,3001,8008,8080,8443,5555");
    let mut timeout_ms: u64 = 400;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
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
            _ => i += 1,
        }
    }

    let mut ports: Vec<u16> = Vec::new();
    for p in ports_spec.split(',') {
        if let Ok(v) = p.trim().parse::<u16>() {
            ports.push(v);
        }
    }

    let hosts = parse_hosts(&cidr);
    let timeout = Duration::from_millis(timeout_ms);
    let results: Arc<Mutex<Vec<(String, Vec<u16>)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let ports = Arc::new(ports);
    let mut handles = Vec::new();

    for ip in hosts {
        let results = Arc::clone(&results);
        let ports = Arc::clone(&ports);
        handles.push(thread::spawn(move || {
            let mut open = Vec::new();
            for &p in ports.iter() {
                let addr = SocketAddr::new(ip, p);
                if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                    open.push(p);
                }
            }
            if !open.is_empty() {
                results.lock().unwrap().push((ip.to_string(), open));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    let mut res = results.lock().unwrap().clone();
    res.sort_by(|a, b| a.0.cmp(&b.0));

    let mut json = String::from("{\"hosts\":[");
    for (idx, (ip, open)) in res.iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        let ports_json: Vec<String> = open
            .iter()
            .map(|p| format!("{{\"port\":{},\"proto\":\"tcp\"}}", p))
            .collect();
        json.push_str(&format!(
            "{{\"ip\":\"{}\",\"ports\":[{}]}}",
            ip,
            ports_json.join(",")
        ));
    }
    json.push_str("]}");
    println!("{}", json);
}
