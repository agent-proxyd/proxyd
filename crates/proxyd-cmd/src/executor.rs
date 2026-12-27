//! Typed command execution for approved handles.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use proxyd_core::{
    ExecutorConfig, MinionResult, MinionTask, TargetCredential, TaskStatus, TASK_VERSION,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::ssh;

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const CA_BUNDLE_PATHS: [&str; 2] = [
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
];
const READER_GRACE: Duration = Duration::from_secs(2);

/// One approved execute request.
#[derive(Debug, Clone)]
pub(crate) struct ExecuteRequest {
    /// Provider or handle identifier.
    pub request_id: String,
    /// Agent name.
    pub agent: String,
    /// Approved scope.
    pub scope: String,
    /// Approved URL for curl executors.
    pub url: String,
    /// Approved claims for typed executors.
    pub claims: BTreeMap<String, String>,
    /// Approved provider credential for SSH executors.
    pub credential: Option<TargetCredential>,
}

/// Command executor interface.
#[async_trait]
pub(crate) trait CommandExecutor: Send + Sync {
    /// Run one approved executed request.
    async fn execute(&self, config: &ExecutorConfig, request: &ExecuteRequest) -> MinionResult;
}

/// Local executor that dispatches by configured executor kind.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct MasterExecutor;

#[async_trait]
impl CommandExecutor for MasterExecutor {
    async fn execute(&self, config: &ExecutorConfig, request: &ExecuteRequest) -> MinionResult {
        match config.kind.as_str() {
            "curl" => CurlExecutor.execute(config, request).await,
            "ssh" => SshExecutor.execute(config, request).await,
            _ => MinionResult::rejected(&request.request_id, "executor kind is not supported"),
        }
    }
}

/// Local SSH executor for the alpha master process.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SshExecutor;

#[async_trait]
impl CommandExecutor for SshExecutor {
    async fn execute(&self, config: &ExecutorConfig, request: &ExecuteRequest) -> MinionResult {
        let Ok(target) = ssh::validate_ssh_request(config, &request.claims) else {
            return MinionResult::rejected(&request.request_id, "ssh request is not allowed");
        };
        let Some(credential) = request.credential.as_ref() else {
            return MinionResult::rejected(&request.request_id, "ssh credential is missing");
        };
        let Some(private_key) = ssh::ssh_private_key(credential) else {
            return MinionResult::rejected(&request.request_id, "ssh credential is not valid");
        };
        let key_file = match tempfile::Builder::new()
            .prefix("proxyd-ssh-key-")
            .tempfile()
        {
            Ok(file) => file,
            Err(_) => return failed_result(&request.request_id, "command could not start"),
        };
        if std::fs::write(key_file.path(), private_key.as_bytes()).is_err() {
            return failed_result(&request.request_id, "command could not start");
        }
        let timeout_seconds = config.effective_timeout_seconds();
        let argv = ssh::ssh_argv(config, &target, &key_file.path().to_string_lossy());
        let mut env = BTreeMap::new();
        let path = std::env::var("PATH").unwrap_or_else(|_| DEFAULT_PATH.to_string());
        if path.len() <= 4096 {
            env.insert("PATH".to_string(), path);
        }
        let task = MinionTask {
            version: TASK_VERSION,
            request_id: request.request_id.clone(),
            agent: request.agent.clone(),
            scope: request.scope.clone(),
            kind: "ssh".to_string(),
            argv,
            cwd: None,
            stdin: None,
            env,
            timeout_seconds,
            max_stdout_bytes: config.effective_max_stdout_bytes(),
            max_stderr_bytes: config.effective_max_stderr_bytes(),
        };
        if let Err(err) = task.validate() {
            return MinionResult::rejected(&request.request_id, err.to_string());
        }
        let result = run_local_task(&task).await;
        drop(key_file);
        result
    }
}

fn failed_result(request_id: &str, error: &str) -> MinionResult {
    MinionResult {
        version: TASK_VERSION,
        request_id: request_id.to_string(),
        status: TaskStatus::Failed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 0,
        error: Some(error.to_string()),
    }
}

/// Local curl executor for the alpha master process.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CurlExecutor;

#[async_trait]
impl CommandExecutor for CurlExecutor {
    async fn execute(&self, config: &ExecutorConfig, request: &ExecuteRequest) -> MinionResult {
        if validate_curl_url(&request.url, &config.allowed_hosts, config.allow_http).is_err() {
            return MinionResult::rejected(&request.request_id, "url is not allowed");
        }
        let timeout_seconds = config.effective_timeout_seconds();
        let argv = curl_argv(
            &request.url,
            timeout_seconds,
            config.allow_http,
            ca_bundle_path(),
        );
        let mut env = std::collections::BTreeMap::new();
        let path = std::env::var("PATH").unwrap_or_else(|_| DEFAULT_PATH.to_string());
        if path.len() <= 4096 {
            env.insert("PATH".to_string(), path);
        }
        let task = MinionTask {
            version: TASK_VERSION,
            request_id: request.request_id.clone(),
            agent: request.agent.clone(),
            scope: request.scope.clone(),
            kind: "curl".to_string(),
            argv,
            cwd: None,
            stdin: None,
            env,
            timeout_seconds,
            max_stdout_bytes: config.effective_max_stdout_bytes(),
            max_stderr_bytes: config.effective_max_stderr_bytes(),
        };
        if let Err(err) = task.validate() {
            return MinionResult::rejected(&request.request_id, err.to_string());
        }
        run_local_task(&task).await
    }
}

/// Validate one approved URL and its allowed authority list.
pub(crate) fn validate_curl_url(
    url: &str,
    allowed_hosts: &[String],
    allow_http: bool,
) -> Result<(), &'static str> {
    if url.is_empty()
        || url.len() > 2048
        || url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\')
    {
        return Err("url is not allowed");
    }
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err("url is not allowed");
    };
    if scheme == "http" && !allow_http {
        return Err("url is not allowed");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err("url is not allowed");
    }
    let host = authority.to_ascii_lowercase();
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err("url is not allowed");
    }
    Ok(())
}

fn ca_bundle_path() -> Option<&'static str> {
    CA_BUNDLE_PATHS
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
}

fn curl_argv(
    url: &str,
    timeout_seconds: u64,
    allow_http: bool,
    ca_bundle: Option<&str>,
) -> Vec<String> {
    let connect_timeout = timeout_seconds.min(5);
    let protocols = if allow_http { "=https,http" } else { "=https" };
    let mut argv = vec![
        "curl".to_string(),
        "-fsS".to_string(),
        "--globoff".to_string(),
        "--max-redirs".to_string(),
        "0".to_string(),
        "--proto".to_string(),
        protocols.to_string(),
        "--proto-redir".to_string(),
        protocols.to_string(),
    ];
    if let Some(ca_bundle) = ca_bundle {
        argv.push("--cacert".to_string());
        argv.push(ca_bundle.to_string());
    }
    argv.extend([
        "--connect-timeout".to_string(),
        connect_timeout.to_string(),
        "--max-time".to_string(),
        timeout_seconds.to_string(),
        "--".to_string(),
        url.to_string(),
    ]);
    argv
}

async fn run_local_task(task: &MinionTask) -> MinionResult {
    let started = Instant::now();
    let mut command = Command::new(&task.argv[0]);
    command.args(&task.argv[1..]);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command.env_clear();
    if !task.env.contains_key("PATH") {
        command.env("PATH", DEFAULT_PATH);
    }
    for (key, value) in &task.env {
        command.env(key, value);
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

    let mut timed_out = false;
    let mut wait_error = false;
    let mut exit_code = None;
    match tokio::time::timeout(Duration::from_secs(task.timeout_seconds), child.wait()).await {
        Ok(Ok(status)) => exit_code = status.code(),
        Ok(Err(_)) => wait_error = true,
        Err(_) => {
            timed_out = true;
            kill_child(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
        }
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
    } else if status == TaskStatus::Failed && exit_code.is_none() {
        Some("command failed".to_string())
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

fn kill_child(child: &mut tokio::process::Child) {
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
mod tests {
    use super::*;

    #[test]
    fn curl_argv_has_no_shell_and_bounds() {
        let argv = curl_argv(
            "https://wttr.in/London?format=3",
            15,
            false,
            Some("/etc/ssl/certs/ca-bundle.crt"),
        );
        assert_eq!(argv[0], "curl");
        assert!(argv.contains(&"--globoff".to_string()));
        assert!(argv.contains(&"--max-redirs".to_string()));
        assert!(argv.contains(&"=https".to_string()));
        assert!(!argv.contains(&"=https,http".to_string()));
        assert!(argv
            .windows(2)
            .any(|pair| { pair == ["--cacert", "/etc/ssl/certs/ca-bundle.crt"] }));
        assert!(argv
            .windows(2)
            .any(|pair| pair == ["--", "https://wttr.in/London?format=3"]));
        assert!(!argv.iter().any(|arg| arg == "-c"));
    }

    #[test]
    fn curl_argv_allows_http_only_when_configured() {
        let argv = curl_argv(
            "http://10.11.86.232:9090/api/v1/query?query=up",
            15,
            true,
            Some("/etc/ssl/certs/ca-bundle.crt"),
        );
        assert!(argv.contains(&"=https,http".to_string()));
        assert!(argv
            .windows(2)
            .any(|pair| pair == ["--", "http://10.11.86.232:9090/api/v1/query?query=up"]));
        assert!(!argv.iter().any(|arg| arg == "-c"));
    }

    #[tokio::test]
    async fn streaming_output_of_unknown_size_is_bounded() {
        let task = MinionTask {
            version: TASK_VERSION,
            request_id: "req-stream".to_string(),
            agent: "bot-a".to_string(),
            scope: "ssh".to_string(),
            kind: "ssh".to_string(),
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "while :; do printf '%0100d' 123; done".to_string(),
            ],
            cwd: None,
            stdin: None,
            env: BTreeMap::new(),
            timeout_seconds: 1,
            max_stdout_bytes: 64,
            max_stderr_bytes: 64,
        };
        let result = run_local_task(&task).await;
        assert_eq!(result.status, TaskStatus::TimedOut);
        assert_eq!(result.stdout.len(), 64);
        assert!(result.stdout_truncated);
    }

    #[tokio::test]
    async fn curl_executor_runs_allowed_http_only_when_enabled() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        if std::process::Command::new("curl")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            else {
                return;
            };
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let url = format!("http://{addr}/api/v1/query?query=up");
        let request = ExecuteRequest {
            request_id: "req-http".to_string(),
            agent: "bot-a".to_string(),
            scope: "prometheus".to_string(),
            url: url.clone(),
            claims: BTreeMap::new(),
            credential: None,
        };
        let allowed = ExecutorConfig {
            kind: "curl".to_string(),
            allowed_hosts: vec![addr.to_string()],
            allow_http: true,
            allowed_users: Vec::new(),
            known_hosts_file: String::new(),
            credential_path: String::new(),
            timeout_seconds: 5,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        };
        let result = CurlExecutor.execute(&allowed, &request).await;
        let _ = server.await;
        assert_eq!(result.status, TaskStatus::Success);
        assert_eq!(result.stdout, "ok");

        let denied = ExecutorConfig {
            allow_http: false,
            ..allowed
        };
        let result = CurlExecutor.execute(&denied, &request).await;
        assert_eq!(result.status, TaskStatus::Rejected);
        assert_eq!(result.error.as_deref(), Some("url is not allowed"));
    }
}
