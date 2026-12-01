use crate::job::JobConfig;
use crate::spawn::{execute, SandboxSpec};
use std::io::{self, BufRead, Write};

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val_part = rest[colon + 1..].trim_start();
    if !val_part.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = val_part[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
            }
            c => out.push(c),
        }
    }
    None
}

fn extract_json_id(line: &str) -> String {
    let Some(idx) = line.find("\"id\"") else {
        return "null".to_string();
    };
    let rest = &line[idx + 4..];
    let Some(colon) = rest.find(':') else {
        return "null".to_string();
    };
    let trimmed = rest[colon + 1..].trim_start();
    if trimmed.starts_with('"') {
        if let Some(end) = trimmed[1..].find('"') {
            return format!("\"{}\"", &trimmed[1..1 + end]);
        }
    }
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        "null".to_string()
    } else {
        digits
    }
}

pub fn run_mcp_server(json_esc: fn(&str) -> String, fmt_report: fn(&crate::spawn::RunReport) -> (String, i32)) {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let msg = raw.trim();
        if msg.is_empty() {
            continue;
        }

        let id = extract_json_id(msg);
        if msg.contains("\"initialize\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"aegis-box\",\"version\":\"0.1.0\"}}}}}}"
            );
            let _ = writeln!(stdout, "{resp}");
        } else if msg.contains("\"tools/list\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tools\":[{{\"name\":\"run_sandboxed\",\"description\":\"Execute a Windows command inside a low-integrity, resource-capped sandbox\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"command\":{{\"type\":\"string\"}}}},\"required\":[\"command\"]}}}}]}}}}"
            );
            let _ = writeln!(stdout, "{resp}");
        } else if msg.contains("\"tools/call\"") {
            let cmd = extract_json_str(msg, "command").unwrap_or_default();
            let comspec =
                std::env::var("COMSPEC").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".to_string());
            let spec = SandboxSpec {
                program: comspec,
                args: vec!["/c".to_string(), cmd],
                allow_env: Vec::new(),
                net_isolate: true,
                stage_files: Vec::new(),
                job: JobConfig {
                    max_memory_bytes: 64 * 1024 * 1024,
                    max_processes: 1,
                    cpu_rate_hundredths: Some(5000),
                },
                timeout_ms: 3000,
                max_output_bytes: 256 * 1024,
            };

            let payload = match execute(&spec) {
                Ok(rep) => {
                    let (report_json, _) = fmt_report(&rep);
                    json_esc(&report_json)
                }
                Err(e) => json_esc(&format!("sandbox error: {e}")),
            };

            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{payload}\"}}]}}}}"
            );
            let _ = writeln!(stdout, "{resp}");
        } else if id != "null" {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
            );
            let _ = writeln!(stdout, "{resp}");
        }
        let _ = stdout.flush();
    }
}