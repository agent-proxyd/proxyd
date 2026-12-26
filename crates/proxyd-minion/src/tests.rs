use std::collections::BTreeMap;
use std::fs;
use std::time::{Duration, Instant};

use proxyd_core::{MinionTask, TaskStatus, MAX_TASK_BYTES};
use serde_json::json;

use crate::{load_task, run_from_file, run_task};

fn base_task(argv: Vec<&str>, timeout_seconds: u64) -> MinionTask {
    MinionTask {
        version: 1,
        request_id: "req-1".to_string(),
        agent: "bot-1".to_string(),
        scope: "read".to_string(),
        kind: "kv-read".to_string(),
        argv: argv.into_iter().map(str::to_string).collect(),
        cwd: None,
        stdin: None,
        env: BTreeMap::new(),
        timeout_seconds,
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
    }
}

#[test]
fn task_validation_rejects_bad_bounds() {
    assert!(base_task(vec!["sh", "-c", "true"], 5).validate().is_ok());

    let mut task = base_task(vec![], 5);
    assert!(task.validate().is_err());

    task = base_task(vec![""], 5);
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 0);
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 601);
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 5);
    task.max_stdout_bytes = 0;
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 5);
    task.max_stdout_bytes = 1024 * 1024 + 1;
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 5);
    task.argv[2] = "bad\0arg".to_string();
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 5);
    task.env.insert("1BAD".to_string(), "x".to_string());
    assert!(task.validate().is_err());

    task = base_task(vec!["sh", "-c", "true"], 5);
    task.cwd = Some("relative/path".to_string());
    assert!(task.validate().is_err());
}

#[test]
fn load_task_rejects_unknown_fields_and_oversize_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("task.json");
    let mut value = serde_json::to_value(base_task(vec!["sh", "-c", "true"], 5)).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(true));
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(load_task(&path).is_err());

    let big = dir.path().join("big.json");
    fs::write(&big, vec![b' '; MAX_TASK_BYTES + 1]).unwrap();
    assert!(load_task(&big).is_err());
}

#[tokio::test]
async fn runs_command_and_captures_output() {
    let task = base_task(vec!["sh", "-c", "printf hello; printf err >&2"], 5);
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Success);
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout, "hello");
    assert_eq!(result.stderr, "err");
    assert!(!result.stdout_truncated);
    assert!(!result.stderr_truncated);
    assert_eq!(result.request_id, "req-1");
}

#[tokio::test]
async fn nonzero_exit_is_failed() {
    let task = base_task(vec!["sh", "-c", "printf out; exit 7"], 5);
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Failed);
    assert_eq!(result.exit_code, Some(7));
    assert_eq!(result.stdout, "out");
    assert!(result.error.is_none());
}

#[tokio::test]
async fn output_is_truncated() {
    let mut task = base_task(vec!["sh", "-c", r#"printf "%0200d" 0"#], 5);
    task.max_stdout_bytes = 16;
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Success);
    assert_eq!(result.stdout.len(), 16);
    assert!(result.stdout.chars().all(|character| character == '0'));
    assert!(result.stdout_truncated);
    assert!(!result.stderr_truncated);
}

#[tokio::test]
async fn timeout_kills_command() {
    let task = base_task(vec!["sh", "-c", "while :; do :; done"], 1);
    let started = Instant::now();
    let result = run_task(&task).await;
    let elapsed = started.elapsed();
    assert_eq!(result.status, TaskStatus::TimedOut);
    assert!(result.exit_code.is_none());
    assert!(result.error.is_some());
    assert!(elapsed < Duration::from_secs(4), "elapsed {elapsed:?}");
}

#[tokio::test]
async fn environment_is_cleared_and_task_env_is_passed() {
    let mut task = base_task(
        vec!["sh", "-c", r#"printf "%s:%s" "$FOO" "${HOME-unset}""#],
        5,
    );
    task.env.insert("FOO".to_string(), "bar".to_string());
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Success);
    assert_eq!(result.stdout, "bar:unset");
}

#[tokio::test]
async fn stdin_is_piped() {
    let mut task = base_task(
        vec!["sh", "-c", r#"IFS= read -r line; printf "%s" "$line""#],
        5,
    );
    task.stdin = Some("hello-stdin\n".to_string());
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Success);
    assert_eq!(result.stdout, "hello-stdin");
}

#[tokio::test]
async fn spawn_failure_returns_failed_result() {
    let task = base_task(vec!["/no/such/proxyd-minion-command"], 5);
    let result = run_task(&task).await;
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.exit_code.is_none());
    assert!(result.error.is_some());
}

#[tokio::test]
async fn run_from_file_loads_and_reports_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("task.json");
    let task = base_task(vec!["sh", "-c", "printf ok"], 5);
    fs::write(&path, serde_json::to_vec(&task).unwrap()).unwrap();
    let result = run_from_file(&path).await;
    assert_eq!(result.status, TaskStatus::Success);
    assert_eq!(result.stdout, "ok");

    let missing = dir.path().join("missing.json");
    let result = run_from_file(&missing).await;
    assert_eq!(result.status, TaskStatus::Rejected);
    assert!(result.error.is_some());
}
