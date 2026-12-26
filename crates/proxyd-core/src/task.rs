use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Current task protocol version.
pub const TASK_VERSION: u32 = 1;
/// Maximum task file size in bytes.
pub const MAX_TASK_BYTES: usize = 64 * 1024;
/// Maximum argument count.
pub const MAX_ARGV_ITEMS: usize = 128;
/// Maximum bytes in one argument.
pub const MAX_ARG_BYTES: usize = 4096;
/// Maximum bytes in all arguments together.
pub const MAX_ARGV_BYTES: usize = 32 * 1024;
/// Maximum environment entries.
pub const MAX_ENV_ITEMS: usize = 32;
/// Maximum bytes in one environment value.
pub const MAX_ENV_VALUE_BYTES: usize = 4096;
/// Maximum stdin bytes.
pub const MAX_STDIN_BYTES: usize = 64 * 1024;
/// Maximum allowed command timeout in seconds.
pub const MAX_TIMEOUT_SECONDS: u64 = 600;
/// Maximum allowed output limit per stream in bytes.
pub const MAX_OUTPUT_BYTES_LIMIT: u64 = 1024 * 1024;

/// One task for a one-shot minion. It contains no token value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MinionTask {
    /// Task protocol version.
    pub version: u32,
    /// Request identifier.
    pub request_id: String,
    /// Agent name.
    pub agent: String,
    /// Approval scope.
    pub scope: String,
    /// Minion type.
    pub kind: String,
    /// Command and arguments. No shell is added.
    pub argv: Vec<String>,
    /// Optional absolute working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional stdin text.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Environment values for the command.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Wall-clock timeout in seconds.
    pub timeout_seconds: u64,
    /// Maximum stdout bytes to keep.
    pub max_stdout_bytes: u64,
    /// Maximum stderr bytes to keep.
    pub max_stderr_bytes: u64,
}

impl MinionTask {
    /// Validate all task bounds before execution.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != TASK_VERSION {
            return Err(CoreError::Validation(
                "task version is not supported".to_string(),
            ));
        }
        for (field, value) in [
            ("request_id", self.request_id.as_str()),
            ("agent", self.agent.as_str()),
            ("scope", self.scope.as_str()),
            ("kind", self.kind.as_str()),
        ] {
            if !valid_task_identifier(value) {
                return Err(CoreError::Validation(format!("task {field} is not valid")));
            }
        }
        if self.argv.is_empty() || self.argv.len() > MAX_ARGV_ITEMS {
            return Err(CoreError::Validation(
                "task argv is empty or too large".to_string(),
            ));
        }
        if self.argv[0].is_empty() {
            return Err(CoreError::Validation(
                "task program path is empty".to_string(),
            ));
        }
        let mut argv_bytes = 0usize;
        for argument in &self.argv {
            if argument.len() > MAX_ARG_BYTES || argument.contains('\0') {
                return Err(CoreError::Validation(
                    "task argument is too large or has a NUL byte".to_string(),
                ));
            }
            argv_bytes = argv_bytes
                .checked_add(argument.len())
                .ok_or_else(|| CoreError::Validation("task argument size overflow".to_string()))?;
        }
        if argv_bytes > MAX_ARGV_BYTES {
            return Err(CoreError::Validation(
                "task arguments are too large".to_string(),
            ));
        }
        if let Some(cwd) = &self.cwd {
            if cwd.is_empty()
                || cwd.len() > 1024
                || cwd.contains('\0')
                || !Path::new(cwd).is_absolute()
                || Path::new(cwd)
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
            {
                return Err(CoreError::Validation(
                    "task cwd must be a safe absolute path".to_string(),
                ));
            }
        }
        if let Some(stdin) = &self.stdin {
            if stdin.len() > MAX_STDIN_BYTES {
                return Err(CoreError::Validation("task stdin is too large".to_string()));
            }
        }
        if self.env.len() > MAX_ENV_ITEMS {
            return Err(CoreError::Validation(
                "task env has too many entries".to_string(),
            ));
        }
        for (key, value) in &self.env {
            if !valid_env_key(key) || value.len() > MAX_ENV_VALUE_BYTES || value.contains('\0') {
                return Err(CoreError::Validation(
                    "task env key or value is invalid".to_string(),
                ));
            }
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > MAX_TIMEOUT_SECONDS {
            return Err(CoreError::Validation(
                "task timeout is out of range".to_string(),
            ));
        }
        if self.max_stdout_bytes == 0
            || self.max_stdout_bytes > MAX_OUTPUT_BYTES_LIMIT
            || self.max_stderr_bytes == 0
            || self.max_stderr_bytes > MAX_OUTPUT_BYTES_LIMIT
        {
            return Err(CoreError::Validation(
                "task output limit is out of range".to_string(),
            ));
        }
        Ok(())
    }
}

fn valid_task_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if key.len() > 128 {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// One minion execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Command exited with code zero.
    Success,
    /// Command failed, could not start, or wait failed.
    Failed,
    /// Command exceeded its deadline.
    TimedOut,
    /// Task validation or loading failed.
    Rejected,
}

/// Result from one one-shot minion.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MinionResult {
    /// Result protocol version.
    pub version: u32,
    /// Request identifier.
    pub request_id: String,
    /// Execution status.
    pub status: TaskStatus,
    /// Exit code when the command completed.
    pub exit_code: Option<i32>,
    /// Bounded stdout text.
    pub stdout: String,
    /// Bounded stderr text.
    pub stderr: String,
    /// Whether stdout was truncated.
    pub stdout_truncated: bool,
    /// Whether stderr was truncated.
    pub stderr_truncated: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Short failure reason.
    pub error: Option<String>,
}

impl MinionResult {
    /// Build a rejected result.
    pub fn rejected(request_id: &str, error: impl Into<String>) -> Self {
        Self {
            version: TASK_VERSION,
            request_id: request_id.to_string(),
            status: TaskStatus::Rejected,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 0,
            error: Some(error.into()),
        }
    }
}
