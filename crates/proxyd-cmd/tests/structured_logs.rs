#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;

#[tokio::test]
async fn startup_failure_prints_one_json_line() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proxyd-cmd"));
    command
        .args(["--config", "/nonexistent/proxyd-config.json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .expect("proxyd-cmd exit timeout")
        .expect("run proxyd-cmd");
    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 1, "stderr: {stderr}");
    let line: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(line["service"], "proxyd-cmd");
    assert_eq!(line["level"], "error");
    assert_eq!(line["event"], "startup_failed");
    assert!(line["time"].as_str().is_some_and(|time| !time.is_empty()));
    assert!(line["message"]
        .as_str()
        .is_some_and(|message| !message.is_empty()));
}
