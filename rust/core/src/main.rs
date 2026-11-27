// lanrecon-core — Rust orchestrator core (reference: orchestrator.py).
//
// Mirrors the Python reference: reads results.json, builds gated steps,
// executes them via `python3 service_actions.py` with timeout + retries,
// writes a JSON report.
//
// Build:  cd rust/core && cargo build --release
// Test:   cd rust/core && cargo test
// Run:    ./target/release/lanrecon-core --from-results ../../recon_x/results.json --plan
//
// ONLY for authorized targets / your own devices.

use std::env;
use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

const WEB_PORTS: &[&str] = &["80", "443", "3000", "3001", "8008", "8080", "8443"];

#[derive(Deserialize)]
struct Port {
    port: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Host {
    ip: String,
    #[serde(default)]
    ports: Vec<Port>,
}

#[derive(Deserialize)]
struct Results {
    #[serde(default)]
    hosts: Vec<Host>,
}

struct Step {
    host: String,
    action: String,
    port: Option<String>,
    requires: Option<String>,
    reason: String,
}

fn parse_args() -> (String, bool, bool, u32, u64) {
    let args: Vec<String> = env::args().collect();
    let mut from = String::new();
    let mut plan = false;
    let mut dry = false;
    let mut retries: u32 = 1;
    let mut timeout_secs: u64 = 60;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--from-results" if i + 1 < args.len() => {
                from = args[i + 1].clone();
                i += 2;
            }
            "--plan" => {
                plan = true;
                i += 1;
            }
            "--dry-run" => {
                dry = true;
                i += 1;
            }
            "--retries" if i + 1 < args.len() => {
                retries = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse().unwrap_or(60);
                i += 2;
            }
            _ => i += 1,
        }
    }
    (from, plan, dry, retries, timeout_secs)
}

// Spawn a child, poll it, kill it if it exceeds `timeout`.
// Returns "ok" | "fail" | "timeout".
fn wait_with_timeout(mut cmd: Command, timeout: Duration) -> &'static str {
    let mut child = match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return "fail",
    };

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() { "ok" } else { "fail" };
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return "timeout";
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                let _ = child.kill();
                return "fail";
            }
        }
    }
}

fn run_action(action: &str, host: &str, port: Option<&str>,
              timeout: Duration, retries: u32) -> &'static str {
    let mut last = "fail";
    for _ in 0..=retries {
        let mut cmd = Command::new("python3");
        cmd.arg("service_actions.py")
            .arg("--action")
            .arg(action)
            .arg("--host")
            .arg(host);
        if let Some(p) = port {
            cmd.arg("--port").arg(p);
        }
        let status = wait_with_timeout(cmd, timeout);
        if status == "ok" {
            return "ok";
        }
        last = status;
    }
    last
}

fn tool_ok(action: &str) -> bool {
    let bin = match action {
        "web" => "httpx",
        "nuclei" => "nuclei",
        "smb" => "enum4linux",
        "ssh" => "ssh-audit",
        _ => return true,
    };
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {} >/dev/null 2>&1", bin))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn build_steps(hosts: &[Host]) -> Vec<Step> {
    let mut steps = Vec::new();
    for h in hosts {
        let mut web: Option<String> = None;
        let mut has_smb = false;
        let mut has_ssh = false;
        let mut ssh_port: Option<String> = None;

        for p in &h.ports {
            if WEB_PORTS.contains(&p.port.as_str())
                || matches!(p.name.as_str(), "http" | "https" | "http-proxy" | "ssl")
            {
                if web.is_none() {
                    web = Some(p.port.clone());
                }
            }
            if p.port == "445" || p.port == "139" || p.name == "smb" {
                has_smb = true;
            }
            if p.port == "22" || p.name == "ssh" {
                has_ssh = true;
                ssh_port = Some(p.port.clone());
            }
        }

        if let Some(port) = web {
            steps.push(Step {
                host: h.ip.clone(),
                action: "web".into(),
                port: Some(port.clone()),
                requires: None,
                reason: format!("веб-порт {}", port),
            });
            steps.push(Step {
                host: h.ip.clone(),
                action: "nuclei".into(),
                port: Some(port),
                requires: Some("web".into()),
                reason: "CVE после успешного web".into(),
            });
        }
        if has_smb {
            steps.push(Step {
                host: h.ip.clone(),
                action: "smb".into(),
                port: None,
                requires: None,
                reason: "открыт SMB".into(),
            });
        }
        if has_ssh {
            steps.push(Step {
                host: h.ip.clone(),
                action: "ssh".into(),
                port: ssh_port,
                requires: None,
                reason: "открыт SSH".into(),
            });
        }
    }
    steps
}

fn main() {
    let (from, plan_only, dry, retries, timeout_secs) = parse_args();
    if from.is_empty() {
        eprintln!(concat!(
            "usage: lanrecon-core --from-results <results.json> ",
            "[--plan] [--dry-run] [--retries N] [--timeout SEC]"
        ));
        std::process::exit(2);
    }
    let data = fs::read_to_string(&from).expect("read results.json");
    let results: Results = serde_json::from_str(&data).expect("parse results.json");
    let steps = build_steps(&results.hosts);
    let timeout = Duration::from_secs(timeout_secs);

    if plan_only {
        let plan: Vec<_> = steps
            .iter()
            .map(|s| {
                json!({
                    "host": s.host,
                    "action": s.action,
                    "port": s.port,
                    "requires": s.requires,
                    "tool_ok": tool_ok(&s.action),
                    "reason": s.reason,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"steps": plan, "count": steps.len()}))
                .unwrap()
        );
        return;
    }

    let mut done: Vec<(String, String)> = Vec::new();
    let mut out: Vec<serde_json::Value> = Vec::new();

    for s in &steps {
        if let Some(req) = &s.requires {
            if !done.contains(&(s.host.clone(), req.clone())) {
                eprintln!("[skip] {} {}: requires {}", s.action, s.host, req);
                out.push(json!({"host": s.host, "action": s.action,
                                "status": "skip", "reason": format!("requires {}", req)}));
                continue;
            }
        }
        if !tool_ok(&s.action) {
            eprintln!("[skip] {} {}: tool missing", s.action, s.host);
            out.push(json!({"host": s.host, "action": s.action,
                            "status": "skip", "reason": "tool missing"}));
            continue;
        }

        let status = if dry {
            "ok".to_string()
        } else {
            run_action(&s.action, &s.host, s.port.as_deref(), timeout, retries)
                .to_string()
        };

        if status == "ok" {
            done.push((s.host.clone(), s.action.clone()));
        }
        eprintln!("[{}] {} {}", status, s.action, s.host);
        out.push(json!({"host": s.host, "action": s.action, "status": status}));
    }

    let report = json!({
        "contract": "lanrecon.orchestration/v1",
        "steps": steps.len(),
        "results": out,
        "done": done.iter()
            .map(|(h, a)| json!({"host": h, "action": a}))
            .collect::<Vec<_>>(),
    });
    let path = "orchestrator_report.json";
    fs::write(path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!("report -> {}", path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_slow_child() {
        let mut cmd = Command::new("sleep");
        cmd.arg("2");
        let status = wait_with_timeout(cmd, Duration::from_millis(200));
        assert_eq!(status, "timeout");
    }

    #[test]
    fn fast_child_reports_ok() {
        let cmd = Command::new("true");
        let status = wait_with_timeout(cmd, Duration::from_secs(5));
        assert_eq!(status, "ok");
    }

    #[test]
    fn failing_child_reports_fail() {
        let cmd = Command::new("false");
        let status = wait_with_timeout(cmd, Duration::from_secs(5));
        assert_eq!(status, "fail");
    }
}
