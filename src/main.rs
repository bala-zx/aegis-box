mod env;
mod job;
mod mcp;
mod net_iso;
mod spawn;
mod token;
mod workspace;

use job::JobConfig;
use spawn::{execute, RunReport, SandboxSpec, Verdict};
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  aegis-box [--mem-mb N] [--cpu-pct N] [--timeout-ms N] [--max-procs N] [--net-isolate] [--stage FILE] [--allow-env KEY] -- <cmd> [args...]\n  aegis-box --serve-stdio\n  aegis-box --mcp"
    );
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn format_report_json(rep: &RunReport) -> (String, i32) {
    let (status, exit_code) = match rep.verdict {
        Verdict::Exited(c) => ("exited", c as i32),
        Verdict::Timeout => ("timeout", 124),
        Verdict::MemoryLimitExceeded => ("memory_limit", 137),
        Verdict::ProcessLimitOrCrash(c) => ("blocked_or_crash", c as i32),
    };

    let json = format!(
        "{{\"status\":\"{}\",\"exit_code\":{},\"elapsed_ms\":{},\"peak_memory_bytes\":{},\"user_time_100ns\":{},\"kernel_time_100ns\":{},\"total_processes\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
        status,
        exit_code,
        rep.elapsed_ms,
        rep.stats.peak_memory_bytes,
        rep.stats.total_user_time_100ns,
        rep.stats.total_kernel_time_100ns,
        rep.stats.total_processes,
        json_escape(&rep.stdout),
        json_escape(&rep.stderr),
    );
    (json, exit_code)
}

fn serve_stdio() -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() < 3 {
            let _ = writeln!(stdout, "{{\"status\":\"bad_request\",\"exit_code\":2}}");
            let _ = stdout.flush();
            continue;
        }

        let timeout_ms = parts[0].parse::<u64>().unwrap_or(3000);
        let mem_mb = parts[1].parse::<usize>().unwrap_or(64);
        let spec = SandboxSpec {
            program: parts[2].to_string(),
            args: parts[3..].iter().map(|s| s.to_string()).collect(),
            allow_env: Vec::new(),
            net_isolate: false,
            stage_files: Vec::new(),
            job: JobConfig {
                max_memory_bytes: mem_mb * 1024 * 1024,
                max_processes: 1,
                cpu_rate_hundredths: Some(5000),
            },
            timeout_ms,
            max_output_bytes: 256 * 1024,
        };

        match execute(&spec) {
            Ok(rep) => {
                let (json, _) = format_report_json(&rep);
                let _ = writeln!(stdout, "{json}");
            }
            Err(err) => {
                let _ = writeln!(
                    stdout,
                    "{{\"status\":\"sandbox_error\",\"error\":\"{}\"}}",
                    json_escape(&err.to_string())
                );
            }
        }
        let _ = stdout.flush();
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut mem_mb: usize = 64;
    let mut cpu_pct: Option<u32> = Some(50);
    let mut timeout_ms: u64 = 3000;
    let mut max_procs: u32 = 1;
    let mut net_isolate = false;
    let mut allow_env: Vec<String> = Vec::new();
    let mut stage_files: Vec<String> = Vec::new();
    let mut cmd: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        if arg == "--" {
            cmd.extend(args);
            break;
        }
        match arg.as_str() {
            "--serve-stdio" => return serve_stdio(),
            "--mcp" => {
                mcp::run_mcp_server(json_escape, format_report_json);
                return ExitCode::SUCCESS;
            }
            "--net-isolate" => net_isolate = true,
            "--mem-mb" => {
                mem_mb = args.next().and_then(|v| v.parse().ok()).unwrap_or(mem_mb);
            }
            "--cpu-pct" => {
                cpu_pct = args.next().and_then(|v| v.parse().ok());
            }
            "--timeout-ms" => {
                timeout_ms = args.next().and_then(|v| v.parse().ok()).unwrap_or(timeout_ms);
            }
            "--max-procs" => {
                max_procs = args.next().and_then(|v| v.parse().ok()).unwrap_or(max_procs);
            }
            "--allow-env" => {
                if let Some(k) = args.next() {
                    allow_env.push(k);
                }
            }
            "--stage" => {
                if let Some(f) = args.next() {
                    stage_files.push(f);
                }
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                cmd.push(other.to_string());
                cmd.extend(args);
                break;
            }
        }
    }

    if cmd.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    let spec = SandboxSpec {
        program: cmd[0].clone(),
        args: cmd[1..].to_vec(),
        allow_env,
        net_isolate,
        stage_files,
        job: JobConfig {
            max_memory_bytes: mem_mb * 1024 * 1024,
            max_processes: max_procs,
            cpu_rate_hundredths: cpu_pct.map(|p| p * 100),
        },
        timeout_ms,
        max_output_bytes: 256 * 1024,
    };

    match execute(&spec) {
        Ok(rep) => {
            let (json, exit_code) = format_report_json(&rep);
            println!("{json}");
            if exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("sandbox error: {err}");
            ExitCode::from(1)
        }
    }
}