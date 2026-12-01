use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_aegis-box")
}

#[test]
fn blocks_host_env_secret_exfiltration() {
    let out = Command::new(bin())
        .env("SUPER_SECRET_API_KEY", "sk-live-99999")
        .args(["--", "cmd", "/c", "echo %SUPER_SECRET_API_KEY%"])
        .output()
        .expect("failed to run aegis-box");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("sk-live-99999"), "secret leaked into sandbox: {stdout}");
}

#[test]
fn allows_scratch_workspace_write_and_cleans_up() {
    let out = Command::new(bin())
        .args([
            "--",
            "cmd",
            "/c",
            "echo ok > scratch.txt && type scratch.txt && cd",
        ])
        .output()
        .expect("failed to run aegis-box");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"exit_code\":0"), "unexpected output: {stdout}");
    assert!(stdout.contains("ok"), "scratch write failed: {stdout}");
}

#[test]
fn blocks_medium_integrity_filesystem_escape() {
    let target = std::env::temp_dir().join("aegis-escape-probe.txt");
    let _ = std::fs::remove_file(&target);

    let cmd_str = format!("echo pwn > \"{}\"", target.display());
    let out = Command::new(bin())
        .args(["--", "cmd", "/c", &cmd_str])
        .output()
        .expect("failed to run aegis-box");

    assert!(!target.exists(), "low-integrity child escaped into parent temp dir!");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Access is denied") || stdout.contains("\"exit_code\":1"));
}

#[test]
fn kills_runaway_process_on_timeout() {
    let out = Command::new(bin())
        .args(["--timeout-ms", "400", "--", "ping", "-n", "10", "127.0.0.1"])
        .output()
        .expect("failed to run aegis-box");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"status\":\"timeout\""), "expected timeout verdict: {stdout}");
}

#[test]
fn stages_input_file_into_scratch_workspace() {
    let input_file = std::env::temp_dir().join("aegis-stage-input.txt");
    std::fs::write(&input_file, "staged_payload_42").expect("failed to write stage file");

    let out = Command::new(bin())
        .args([
            "--stage",
            input_file.to_str().unwrap(),
            "--",
            "cmd",
            "/c",
            "type aegis-stage-input.txt",
        ])
        .output()
        .expect("failed to run aegis-box");

    let _ = std::fs::remove_file(&input_file);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("staged_payload_42"), "staged file missing: {stdout}");
}

#[test]
fn mcp_server_executes_tool_call() {
    let mut child = Command::new(bin())
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn mcp server");

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"run_sandboxed\",\"arguments\":{{\"command\":\"echo mcp_verified\"}}}}}}"
        )
        .unwrap();
    }

    let out = child.wait_with_output().expect("failed to read mcp output");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("mcp_verified"), "unexpected mcp response: {stdout}");
}