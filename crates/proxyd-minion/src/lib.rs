//! One-shot minion runtime for proxyd.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use proxyd_core::{CoreError, MinionResult, MinionTask, TaskStatus, MAX_TASK_BYTES, TASK_VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const READER_GRACE: Duration = Duration::from_secs(2);

/// Load and validate one task file.
pub fn load_task(path: &Path) -> Result<MinionTask, CoreError> {
    let metadata = fs::metadata(path)
        .map_err(|_| CoreError::Validation("cannot read task file".to_string()))?;
    if !metadata.is_file() {
        return Err(CoreError::Validation(
            "task path is not a regular file".to_string(),
        ));
    }
    if metadata.len() > MAX_TASK_BYTES as u64 {
        return Err(CoreError::Validation("task file is too large".to_string()));
    }
    let file =
        File::open(path).map_err(|_| CoreError::Validation("cannot open task file".to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_TASK_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| CoreError::Validation("cannot read task file".to_string()))?;
    if raw.len() > MAX_TASK_BYTES {
        return Err(CoreError::Validation("task file is too large".to_string()));
    }
    let task: MinionTask = serde_json::from_slice(&raw)
        .map_err(|_| CoreError::Validation("task JSON is invalid".to_string()))?;
    task.validate()?;
    Ok(task)
}

/// Load one task file and execute it. Invalid tasks return a rejected result.
pub async fn run_from_file(path: &Path) -> MinionResult {
    match load_task(path) {
        Ok(task) => run_task(&task).await,
        Err(err) => MinionResult::rejected("", err.to_string()),
    }
}

/// Execute one validated task and return one bounded result.
pub async fn run_task(task: &MinionTask) -> MinionResult {
    if let Err(err) = task.validate() {
        return MinionResult::rejected("", err.to_string());
    }
    let started = Instant::now();
    let mut command = Command::new(&task.argv[0]);
    command.args(&task.argv[1..]);
    command.stdin(if task.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command.env_clear();
    if !task.env.contains_key("PATH") {
        command.env("PATH", DEFAULT_PATH);
    }
    for (key, value) in &task.env {
        command.env(key, value);
    }
    if let Some(cwd) = &task.cwd {
        command.current_dir(cwd);
    }
    command.kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            return MinionResult {
                version: TASK_VERSION,
                request_id: task.request_id.clone(),
                status: TaskStatus::Failed,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: elapsed_ms(started),
                error: Some("command could not start".to_string()),
            };
        }
    };

    let stdout_task = child
        .stdout
        .take()
        .map(|reader| tokio::spawn(read_bounded(reader, task.max_stdout_bytes)));
    let stderr_task = child
        .stderr
        .take()
        .map(|reader| tokio::spawn(read_bounded(reader, task.max_stderr_bytes)));
    let stdin_task = match (task.stdin.as_ref(), child.stdin.take()) {
        (Some(input), Some(mut stdin)) => {
            let input = input.clone();
            Some(tokio::spawn(async move {
                let _ = stdin.write_all(input.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }))
        }
        _ => None,
    };

    let mut timed_out = false;
    let mut wait_error = false;
    let mut exit_code = None;
    match tokio::time::timeout(Duration::from_secs(task.timeout_seconds), child.wait()).await {
        Ok(Ok(status)) => {
            exit_code = status.code();
        }
        Ok(Err(_)) => {
            wait_error = true;
        }
        Err(_) => {
            timed_out = true;
            kill_child(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
        }
    }
    if let Some(task) = stdin_task {
        task.abort();
    }

    let (stdout, stdout_truncated, stdout_error) = collect_reader(stdout_task).await;
    let (stderr, stderr_truncated, stderr_error) = collect_reader(stderr_task).await;
    let read_error = stdout_error || stderr_error;

    let status = if timed_out {
        TaskStatus::TimedOut
    } else if wait_error || read_error {
        TaskStatus::Failed
    } else if exit_code == Some(0) {
        TaskStatus::Success
    } else {
        TaskStatus::Failed
    };
    let error = if timed_out {
        Some("command timed out".to_string())
    } else if wait_error || read_error {
        Some("command could not complete".to_string())
    } else {
        None
    };

    MinionResult {
        version: TASK_VERSION,
        request_id: task.request_id.clone(),
        status,
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_truncated,
        stderr_truncated,
        duration_ms: elapsed_ms(started),
        error,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn kill_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(id) = child.id() {
        if let Ok(raw) = i32::try_from(id) {
            if let Some(pid) = rustix::process::Pid::from_raw(raw) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
    }
    let _ = child.start_kill();
}

async fn read_bounded<R: AsyncRead + Unpin>(mut reader: R, limit: u64) -> (Vec<u8>, bool, bool) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut read_error = false;
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Ok(count) => {
                let remaining = limit.saturating_sub(output.len() as u64);
                let take = usize::try_from(remaining.min(count as u64)).unwrap_or(0);
                if take > 0 {
                    output.extend_from_slice(&buffer[..take]);
                }
                if count as u64 > remaining {
                    truncated = true;
                }
            }
            Err(_) => {
                read_error = true;
                break;
            }
        }
    }
    (output, truncated, read_error)
}

async fn collect_reader(
    task: Option<tokio::task::JoinHandle<(Vec<u8>, bool, bool)>>,
) -> (Vec<u8>, bool, bool) {
    let Some(task) = task else {
        return (Vec::new(), false, false);
    };
    match tokio::time::timeout(READER_GRACE, task).await {
        Ok(Ok((bytes, truncated, error))) => (bytes, truncated, error),
        _ => (Vec::new(), true, true),
    }
}

#[cfg(test)]
mod tests;
