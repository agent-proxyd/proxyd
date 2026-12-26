#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn startup_log_is_one_json_line() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxyd-auditor"))
        .args(["--listen", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("startup log timeout")
        .unwrap()
        .unwrap();
    let value: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(value["service"], "proxyd-auditor");
    assert_eq!(value["level"], "info");
    assert_eq!(value["event"], "listening");
    assert!(value["time"].as_str().is_some_and(|time| !time.is_empty()));
    assert!(value["message"]
        .as_str()
        .is_some_and(|message| !message.is_empty()));
    let _ = child.kill().await;
}
