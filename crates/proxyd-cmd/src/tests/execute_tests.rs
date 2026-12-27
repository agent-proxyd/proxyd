use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use proxyd_core::{Config, ExecutorConfig, MinionResult, TaskStatus, TASK_VERSION};
use serde_json::{json, Value};

use crate::audit::AuditSink;
use crate::config::validate_executors;
use crate::executor::{validate_curl_url, CommandExecutor, ExecuteRequest};
use crate::server::{Clock, Server};

use super::support::{
    base_config, hash_hex, structured, test_context_with, tool_call, write_token, MemoryAudit,
    TestClock,
};

#[derive(Default)]
struct FakeExecutor {
    calls: Mutex<Vec<String>>,
}

impl FakeExecutor {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl CommandExecutor for FakeExecutor {
    async fn execute(&self, _config: &ExecutorConfig, request: &ExecuteRequest) -> MinionResult {
        self.calls.lock().unwrap().push(request.url.clone());
        MinionResult {
            version: TASK_VERSION,
            request_id: request.request_id.clone(),
            status: TaskStatus::Success,
            exit_code: Some(0),
            stdout: "weather: sunny".to_string(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 5,
            error: None,
        }
    }
}

fn weather_executor(kind: &str, hosts: &[&str]) -> ExecutorConfig {
    ExecutorConfig {
        kind: kind.to_string(),
        allowed_hosts: hosts.iter().map(|host| (*host).to_string()).collect(),
        allow_http: false,
        allowed_users: Vec::new(),
        known_hosts_file: String::new(),
        credential_path: String::new(),
        timeout_seconds: 15,
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
    }
}

fn weather_cfg(bao_url: &str, token: &str) -> Config {
    let mut cfg = base_config(bao_url, token, token);
    cfg.agents[0].credential_sha256 = hash_hex("cred-a");
    cfg.agents[0].allowed_scopes.push("weather".to_string());
    cfg.agents[0]
        .allowed_paths
        .insert("weather".to_string(), vec!["weather/current".to_string()]);
    cfg.executors.insert(
        "weather".to_string(),
        weather_executor("curl", &["weather.test"]),
    );
    cfg
}

async fn executor_context(
    executor: Arc<FakeExecutor>,
    mutate: impl FnOnce(&mut Config),
) -> (Arc<Server>, Arc<MemoryAudit>, tempfile::TempDir) {
    let (bao_url, _bao) = super::support::start_fake_bao().await;
    let dir = tempfile::tempdir().unwrap();
    let token = write_token(&dir, "a.token", "enroll-a");
    let mut cfg = weather_cfg(&bao_url, &token);
    mutate(&mut cfg);
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let clock = TestClock::new(Instant::now());
    let clock_trait: Arc<dyn Clock> = clock;
    let server = Arc::new(
        Server::new_with_clock_and_executor(cfg, audit_sink, clock_trait, executor).unwrap(),
    );
    (server, audit, dir)
}

async fn approve(server: &Arc<Server>, scope: &str, path: &str, claims: Value) -> String {
    let result = tool_call(
        server,
        "cred-a",
        "request_approval",
        json!({
            "scope": scope,
            "reason": "weather check",
            "path": path,
            "claims": claims,
        }),
    )
    .await;
    assert!(
        !super::support::is_error(&result),
        "request failed: {result}"
    );
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    let result = tool_call(server, "cred-a", "poll_approval", json!({"handle": handle})).await;
    assert_eq!(structured(&result)["status"], "approved");
    handle
}

#[tokio::test]
async fn approved_execute_runs_once_with_approved_url() {
    let fake = Arc::new(FakeExecutor::default());
    let (server, audit, _dir) = executor_context(Arc::clone(&fake), |_| {}).await;
    let url = "https://weather.test/current?format=3";
    let handle = approve(&server, "weather", "weather/current", json!({"url": url})).await;

    let result = tool_call(
        &server,
        "cred-a",
        "execute",
        json!({"handle": handle, "url": "https://evil.test/"}),
    )
    .await;
    assert!(
        !super::support::is_error(&result),
        "execute failed: {result}"
    );
    let data = structured(&result);
    assert_eq!(data["status"], "success");
    assert_eq!(data["exit_code"], 0);
    assert_eq!(data["stdout"], "weather: sunny");
    assert_eq!(fake.calls(), vec![url.to_string()]);

    let again = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&again));
    assert!(super::support::result_text(&again).contains("already executed"));
    assert_eq!(fake.calls().len(), 1);

    let metrics = server.metrics_text();
    assert!(metrics.contains("proxyd_cmd_mcp_tool_calls_total{tool=\"execute\",outcome=\"ok\"} 1"));

    let audit_text = audit.text();
    assert!(audit_text.contains("\"event\":\"execute\""));
    assert!(audit_text.contains("\"status\":\"ok\""));
    for forbidden in [
        url,
        "weather: sunny",
        "cred-a",
        "enroll-a",
        "issued-token-secret",
    ] {
        assert!(
            !audit_text.contains(forbidden),
            "audit leaked {forbidden}: {audit_text}"
        );
    }
    for forbidden in [url, "cred-a", "enroll-a", "issued-token-secret"] {
        assert!(
            !result.to_string().contains(forbidden),
            "result leaked {forbidden}: {result}"
        );
    }
}

#[tokio::test]
async fn execute_refuses_wrong_host_before_running() {
    let fake = Arc::new(FakeExecutor::default());
    let (server, audit, _dir) = executor_context(Arc::clone(&fake), |_| {}).await;
    let url = "https://evil.test/weather";
    let handle = approve(&server, "weather", "weather/current", json!({"url": url})).await;

    let result = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&result));
    assert!(super::support::result_text(&result).contains("url is not allowed"));
    assert!(fake.calls().is_empty());

    let audit_text = audit.text();
    assert!(audit_text.contains("\"event\":\"execute_refused\""));
    assert!(audit_text.contains("\"status\":\"url_not_allowed\""));
    assert!(!audit_text.contains("evil.test"));
}

#[tokio::test]
async fn execute_refuses_missing_claim_and_missing_executor() {
    let fake = Arc::new(FakeExecutor::default());
    let (server, audit, _dir) = executor_context(Arc::clone(&fake), |_| {}).await;

    let handle = approve(&server, "weather", "weather/current", json!({})).await;
    let result = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&result));
    assert!(super::support::result_text(&result).contains("url is not allowed"));

    let handle = approve(
        &server,
        "read",
        "secret/data/app",
        json!({"url": "https://weather.test/current"}),
    )
    .await;
    let result = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&result));
    assert!(super::support::result_text(&result).contains("no executor configured"));
    assert!(fake.calls().is_empty());

    let audit_text = audit.text();
    assert!(audit_text.contains("\"status\":\"executor_not_configured\""));
}

#[tokio::test]
async fn execute_refuses_unapproved_and_cross_agent_handles() {
    let fake = Arc::new(FakeExecutor::default());
    let (server, audit, _dir) = executor_context(Arc::clone(&fake), |_| {}).await;
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "weather",
            "reason": "weather check",
            "path": "weather/current",
            "claims": {"url": "https://weather.test/current"},
        }),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    let result = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&result));
    assert!(super::support::result_text(&result).contains("not approved"));
    assert!(fake.calls().is_empty());
    assert!(audit.text().contains("\"status\":\"not_approved\""));

    let result = tool_call(&server, "cred-b", "execute", json!({"handle": handle})).await;
    assert!(super::support::is_error(&result));
    assert!(fake.calls().is_empty());
}

#[test]
fn validate_curl_url_enforces_https_host_and_shape() {
    let hosts = vec!["wttr.in".to_string()];
    for good in [
        "https://wttr.in/London?format=3",
        "https://WTTR.IN/London",
        "https://wttr.in/",
    ] {
        assert!(
            validate_curl_url(good, &hosts, false).is_ok(),
            "refused {good}"
        );
    }
    for bad in [
        "http://wttr.in/London",
        "https://evil.in/London",
        "https://wttr.in@evil.in/London",
        "https://wttr.in.evil.in/London",
        "https://wttr.in:443/London",
        "https:///London",
        "https://wttr.in/Lon don",
        "https://wttr.in/Lon\ndon",
        "ftp://wttr.in/London",
    ] {
        assert!(
            validate_curl_url(bad, &hosts, false).is_err(),
            "allowed {bad}"
        );
    }
}

#[test]
fn validate_curl_url_allows_configured_http_authority() {
    let hosts = vec!["10.11.86.232:9090".to_string(), "wttr.in".to_string()];
    let prom = "http://10.11.86.232:9090/api/v1/query?query=up";
    assert!(validate_curl_url(prom, &hosts, false).is_err());
    assert!(validate_curl_url(prom, &hosts, true).is_ok());
    assert!(validate_curl_url("http://wttr.in/London", &hosts, true).is_ok());
    assert!(validate_curl_url("http://wttr.in/London", &hosts, false).is_err());
    for bad in [
        "http://10.11.86.232:9091/api/v1/query?query=up",
        "http://10.11.86.232:9090@evil.in/api/v1/query",
        "http://evil.in/api/v1/query",
        "ftp://10.11.86.232:9090/api/v1/query",
    ] {
        assert!(
            validate_curl_url(bad, &hosts, true).is_err(),
            "allowed {bad}"
        );
    }
    assert!(validate_curl_url(
        "https://10.11.86.232:9090/api/v1/query?query=up",
        &hosts,
        false
    )
    .is_ok());
}

#[test]
fn validate_executors_checks_kind_hosts_and_bounds() {
    let good = BTreeMap::from([
        (
            "weather".to_string(),
            ExecutorConfig {
                kind: "curl".to_string(),
                allowed_hosts: vec!["wttr.in".to_string()],
                allow_http: false,
                allowed_users: Vec::new(),
                known_hosts_file: String::new(),
                credential_path: String::new(),
                timeout_seconds: 0,
                max_stdout_bytes: 0,
                max_stderr_bytes: 0,
            },
        ),
        (
            "prometheus".to_string(),
            ExecutorConfig {
                kind: "curl".to_string(),
                allowed_hosts: vec!["10.11.86.232:9090".to_string()],
                allow_http: true,
                allowed_users: Vec::new(),
                known_hosts_file: String::new(),
                credential_path: String::new(),
                timeout_seconds: 10,
                max_stdout_bytes: 16384,
                max_stderr_bytes: 4096,
            },
        ),
    ]);
    assert!(validate_executors(&good).is_ok());

    let bads = vec![
        (
            "bad scope",
            "bad scope",
            weather_executor("curl", &["wttr.in"]),
        ),
        ("weather", "bad kind", weather_executor("sh", &["wttr.in"])),
        ("weather", "no hosts", weather_executor("curl", &[])),
        (
            "weather",
            "url host",
            weather_executor("curl", &["https://wttr.in"]),
        ),
        (
            "weather",
            "path host",
            weather_executor("curl", &["wttr.in/x"]),
        ),
        (
            "weather",
            "port zero",
            weather_executor("curl", &["wttr.in:0"]),
        ),
        (
            "weather",
            "port too large",
            weather_executor("curl", &["wttr.in:65536"]),
        ),
        (
            "weather",
            "port not numeric",
            weather_executor("curl", &["wttr.in:abc"]),
        ),
        (
            "weather",
            "port empty",
            weather_executor("curl", &["wttr.in:"]),
        ),
        (
            "weather",
            "two ports",
            weather_executor("curl", &["wttr.in:443:80"]),
        ),
        (
            "weather",
            "space host",
            weather_executor("curl", &["wttr in"]),
        ),
        (
            "weather",
            "wildcard host",
            weather_executor("curl", &["*.wttr.in"]),
        ),
        (
            "weather",
            "long timeout",
            ExecutorConfig {
                timeout_seconds: 601,
                ..weather_executor("curl", &["wttr.in"])
            },
        ),
        (
            "weather",
            "long stdout",
            ExecutorConfig {
                max_stdout_bytes: 1024 * 1024 + 1,
                ..weather_executor("curl", &["wttr.in"])
            },
        ),
        (
            "weather",
            "long stderr",
            ExecutorConfig {
                max_stderr_bytes: 1024 * 1024 + 1,
                ..weather_executor("curl", &["wttr.in"])
            },
        ),
    ];
    for (scope, name, executor) in bads {
        let map = BTreeMap::from([(scope.to_string(), executor)]);
        assert!(validate_executors(&map).is_err(), "accepted {name}");
    }
}

#[tokio::test]
async fn tools_list_includes_execute() {
    let ctx = test_context_with(|_| {}).await;
    let (status, value) =
        super::support::call_http(&ctx.server, "cred-a", "tools/list", Value::Null).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let names: Vec<&str> = value["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"execute"), "tools: {names:?}");
}
