use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use proxyd_core::{
    path_denied, path_under_prefix, validate_claims, validate_scope, validate_secret_path,
    AgentConfig, ApprovalProvider, ApprovalRequest, Config, CoreError, CredentialProvider,
    CredentialRequest, ExecutorConfig, HandleEntry, HandleStatus, PollStart, SecretString,
    TaskStatus,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::approval::ApprovalUi;
use crate::audit::{AuditLogger, AuditSink};
use crate::config::{
    check_listener_tls, validate_agents, validate_approval, validate_executors, validate_tiers,
};
use crate::error::{AppError, AppResult};
use crate::executor::{validate_curl_url, CommandExecutor, ExecuteRequest, MasterExecutor};
use crate::metrics::Metrics;
use crate::providers::{self, Providers, TierRuntime};
use crate::ssh::validate_ssh_request;

/// Time after approval expiry when a handle remains open for collection.
pub(crate) const HANDLE_COLLECT_GRACE: Duration = Duration::from_secs(5 * 60);
const MAX_HANDLES: usize = 1024;
const ONE_MINUTE: Duration = Duration::from_secs(60);
const FALLBACK_EXPIRES_SECONDS: u64 = 3600;
const EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Tool result type.
pub(crate) type ToolResult = Result<Value, String>;

/// Clock abstraction for handle expiry.
pub(crate) trait Clock: Send + Sync {
    /// Return the current monotonic time.
    fn now(&self) -> Instant;
}

/// System monotonic clock.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Debug, Default)]
struct AgentState {
    pending: u64,
    window: Option<Instant>,
    count: u64,
}

/// Runtime state for one agent.
#[derive(Debug)]
pub(crate) struct AgentRuntime {
    pub(crate) cfg: AgentConfig,
    pub(crate) cred_hash: Option<[u8; 32]>,
    pub(crate) cert_hash: Option<[u8; 32]>,
    pub(crate) tier: Arc<TierRuntime>,
    state: Mutex<AgentState>,
}

impl AgentRuntime {
    fn new(
        cfg: AgentConfig,
        cred_hash: Option<[u8; 32]>,
        cert_hash: Option<[u8; 32]>,
        tier: Arc<TierRuntime>,
    ) -> Self {
        Self {
            cfg,
            cred_hash,
            cert_hash,
            tier,
            state: Mutex::new(AgentState::default()),
        }
    }

    /// Enforce the per-agent rolling-minute rate limit.
    pub(crate) fn allow(&self, now: Instant) -> bool {
        let limit = self.cfg.effective_rate_per_minute();
        let mut state = lock(&self.state);
        if state
            .window
            .is_none_or(|window| now.saturating_duration_since(window) >= ONE_MINUTE)
        {
            state.window = Some(now);
            state.count = 0;
        }
        if state.count >= limit {
            return false;
        }
        state.count += 1;
        true
    }

    /// Reserve one pending concurrency slot.
    pub(crate) fn reserve(&self) -> bool {
        let max = self.cfg.effective_max_concurrent();
        let mut state = lock(&self.state);
        if state.pending >= max {
            return false;
        }
        state.pending += 1;
        true
    }

    /// Release one pending concurrency slot.
    pub(crate) fn release(&self) {
        let mut state = lock(&self.state);
        if state.pending > 0 {
            state.pending -= 1;
        }
    }

    /// Return whether this agent may request the scope.
    pub(crate) fn scope_allowed(&self, scope: &str) -> bool {
        self.cfg
            .allowed_scopes
            .iter()
            .any(|allowed| allowed == scope)
    }

    /// Return whether this agent may read path in scope.
    pub(crate) fn path_allowed(&self, scope: &str, path: &str) -> bool {
        if path_denied(path) {
            return false;
        }
        self.cfg.allowed_paths.get(scope).is_some_and(|prefixes| {
            prefixes
                .iter()
                .any(|prefix| path_under_prefix(path, prefix))
        })
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> u64 {
        lock(&self.state).pending
    }
}

/// Shared proxy state.
pub struct Server {
    pub(crate) agents: BTreeMap<String, Arc<AgentRuntime>>,
    pub(crate) handles: Mutex<HashMap<String, HandleEntry>>,
    pub(crate) clock: Arc<dyn Clock>,
    audit: AuditLogger,
    metrics: Metrics,
    executors: BTreeMap<String, ExecutorConfig>,
    executor: Arc<dyn CommandExecutor>,
    approval_ui: Option<Arc<ApprovalUi>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Server")
            .field("agents", &self.agents.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn decode_sha256(value: &str, agent: &str, field: &str) -> AppResult<[u8; 32]> {
    let raw = hex::decode(value)
        .map_err(|_| AppError::Message(format!("agent {agent:?} {field} is not hex SHA-256")))?;
    raw.try_into()
        .map_err(|_| AppError::Message(format!("agent {agent:?} {field} is not hex SHA-256")))
}

fn load_credential_hash(agent: &AgentConfig) -> AppResult<Option<[u8; 32]>> {
    if !agent.credential_sha256.is_empty() {
        return decode_sha256(&agent.credential_sha256, &agent.name, "credential_sha256").map(Some);
    }
    if !agent.credential_file.is_empty() {
        let raw = std::fs::read_to_string(&agent.credential_file)
            .map_err(|err| AppError::Message(format!("read credential file: {err}")))?;
        let digest = Sha256::digest(raw.trim().as_bytes());
        return Ok(Some(digest.into()));
    }
    Ok(None)
}

fn load_cert_hash(agent: &AgentConfig) -> AppResult<Option<[u8; 32]>> {
    if agent.client_cert_sha256.is_empty() {
        return Ok(None);
    }
    decode_sha256(&agent.client_cert_sha256, &agent.name, "client_cert_sha256").map(Some)
}

impl Server {
    /// Build a server with the configured providers and system clock.
    pub fn new(cfg: Config, audit: Arc<dyn AuditSink>) -> AppResult<Self> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Self::new_with_clock(cfg, audit, clock)
    }

    /// Build a server with the configured providers and an explicit clock.
    pub(crate) fn new_with_clock(
        cfg: Config,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> AppResult<Self> {
        let providers = providers::build(&cfg)?;
        Self::new_with_providers_and_clock(cfg, audit, clock, providers)
    }

    /// Build a server with explicit approval and credential providers.
    pub fn new_with_providers(
        cfg: Config,
        audit: Arc<dyn AuditSink>,
        approval: Arc<dyn ApprovalProvider>,
        credential: Arc<dyn CredentialProvider>,
    ) -> AppResult<Self> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let providers = providers::injected(&cfg, approval, credential);
        Self::new_with_providers_and_clock(cfg, audit, clock, providers)
    }

    pub(crate) fn new_with_providers_and_clock(
        cfg: Config,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        providers: Providers,
    ) -> AppResult<Self> {
        Self::new_with_providers_and_clock_and_executor(
            cfg,
            audit,
            clock,
            providers,
            Arc::new(MasterExecutor),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_clock_and_executor(
        cfg: Config,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        executor: Arc<dyn CommandExecutor>,
    ) -> AppResult<Self> {
        let providers = providers::build(&cfg)?;
        Self::new_with_providers_and_clock_and_executor(cfg, audit, clock, providers, executor)
    }

    pub(crate) fn new_with_providers_and_clock_and_executor(
        cfg: Config,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        providers: Providers,
        executor: Arc<dyn CommandExecutor>,
    ) -> AppResult<Self> {
        validate_tiers(&cfg)?;
        check_listener_tls(&cfg)?;
        validate_agents(&cfg)?;
        validate_executors(&cfg.executors)?;
        validate_approval(&cfg)?;
        let approval_ui = providers.approval_ui;
        let tiers = providers.tiers;
        let executors = cfg.executors.clone();

        let mut agents = BTreeMap::new();
        let mut seen_credentials: BTreeMap<[u8; 32], String> = BTreeMap::new();
        let mut seen_certificates: BTreeMap<[u8; 32], String> = BTreeMap::new();
        for agent_cfg in &cfg.agents {
            if agents.contains_key(&agent_cfg.name) {
                return Err(AppError::Message(format!(
                    "duplicate agent {:?}",
                    agent_cfg.name
                )));
            }
            let cred_hash = load_credential_hash(agent_cfg)?;
            if let Some(hash) = &cred_hash {
                if let Some(other) = seen_credentials.get(hash) {
                    return Err(AppError::Message(format!(
                        "agents {:?} and {:?} share one credential",
                        other, agent_cfg.name
                    )));
                }
                seen_credentials.insert(*hash, agent_cfg.name.clone());
            }
            let cert_hash = load_cert_hash(agent_cfg)?;
            if let Some(hash) = &cert_hash {
                if let Some(other) = seen_certificates.get(hash) {
                    return Err(AppError::Message(format!(
                        "agents {:?} and {:?} share one client certificate",
                        other, agent_cfg.name
                    )));
                }
                seen_certificates.insert(*hash, agent_cfg.name.clone());
            }
            if cred_hash.is_none() && cert_hash.is_none() {
                return Err(AppError::Message(format!(
                    "agent {:?} needs a bearer credential or client_cert_sha256",
                    agent_cfg.name
                )));
            }
            let tier_name = agent_cfg.effective_approval_tier(&cfg);
            let Some(tier) = tiers.get(tier_name).cloned() else {
                return Err(AppError::Message(format!(
                    "agent {:?} approval_tier {tier_name:?} is not a built tier",
                    agent_cfg.name
                )));
            };
            agents.insert(
                agent_cfg.name.clone(),
                Arc::new(AgentRuntime::new(
                    agent_cfg.clone(),
                    cred_hash,
                    cert_hash,
                    tier,
                )),
            );
        }

        Ok(Self {
            agents,
            handles: Mutex::new(HashMap::new()),
            clock,
            audit: AuditLogger::new(audit),
            metrics: Metrics::new(),
            executors,
            executor,
            approval_ui,
        })
    }

    /// Build the human approval router when a local approval UI exists.
    pub(crate) fn approval_router(&self) -> Option<axum::Router> {
        self.approval_ui.as_ref().map(|ui| ui.router())
    }

    /// Find one agent by name.
    pub(crate) fn agent(&self, name: &str) -> Option<Arc<AgentRuntime>> {
        self.agents.get(name).cloned()
    }

    /// Authenticate a bearer credential with constant-time hash comparison.
    pub(crate) fn authenticate(&self, credential: &str) -> Option<Arc<AgentRuntime>> {
        if credential.is_empty() {
            return None;
        }
        let sum: [u8; 32] = Sha256::digest(credential.as_bytes()).into();
        let mut found = None;
        for agent in self.agents.values() {
            if agent
                .cred_hash
                .is_some_and(|hash| bool::from(sum.ct_eq(&hash)))
            {
                found = Some(Arc::clone(agent));
            }
        }
        found
    }

    /// Authenticate a DER client certificate with constant-time hash comparison.
    pub(crate) fn authenticate_certificate(&self, der: &[u8]) -> Option<Arc<AgentRuntime>> {
        if der.is_empty() {
            return None;
        }
        let sum: [u8; 32] = Sha256::digest(der).into();
        let mut found = None;
        for agent in self.agents.values() {
            if agent
                .cert_hash
                .is_some_and(|hash| bool::from(sum.ct_eq(&hash)))
            {
                found = Some(Arc::clone(agent));
            }
        }
        found
    }

    /// Write one audit event.
    pub(crate) fn audit_log(
        &self,
        event: &str,
        agent: Option<&AgentRuntime>,
        scope: &str,
        handle: &str,
        status: &str,
    ) {
        let name = agent.map(|item| item.cfg.name.as_str()).unwrap_or("");
        let tier = agent
            .map(|item| item.tier.name.as_str())
            .unwrap_or_default();
        self.metrics.audit_event(event, status);
        self.audit.log(event, tier, name, scope, handle, status);
    }

    /// Record one MCP request.
    pub(crate) fn record_mcp_request(&self, method: &str, outcome: &str) {
        self.metrics.mcp_request(method, outcome);
    }

    /// Record one MCP tool call.
    pub(crate) fn record_tool_call(&self, tool: &str, outcome: &str) {
        self.metrics.tool_call(tool, outcome);
    }

    /// Record one refused MCP authentication attempt.
    pub(crate) fn record_auth_refused(&self) {
        self.metrics.auth_refused();
    }

    /// Render Prometheus metrics text.
    pub fn metrics_text(&self) -> String {
        self.metrics.render()
    }

    /// Expire handles at one explicit monotonic time.
    pub(crate) fn expire_handles_at(&self, now: Instant) -> usize {
        let mut expired_agents = Vec::new();
        {
            let mut handles = lock(&self.handles);
            for entry in handles.values_mut() {
                if entry.expire_if_due(now) {
                    expired_agents.push(entry.agent.clone());
                }
            }
        }
        for name in &expired_agents {
            if let Some(agent) = self.agents.get(name) {
                agent.release();
            }
        }
        self.metrics.handles_expired(expired_agents.len());
        expired_agents.len()
    }

    /// Expire handles using the configured clock.
    pub(crate) fn expire_handles(&self) -> usize {
        self.expire_handles_at(self.clock.now())
    }

    /// Start the periodic expiry sweep task.
    pub(crate) fn start_expiry_task(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.start_expiry_task_with_interval(EXPIRY_SWEEP_INTERVAL)
    }

    /// Start the periodic expiry sweep task with an explicit interval.
    pub(crate) fn start_expiry_task_with_interval(
        self: &Arc<Self>,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let _ = ticker.tick().await;
                let _ = server.expire_handles();
            }
        })
    }

    /// Start one approval request.
    pub(crate) async fn tool_request_approval(
        &self,
        agent: &AgentRuntime,
        args: &Map<String, Value>,
    ) -> ToolResult {
        let _ = self.expire_handles();
        let scope = args.get("scope").and_then(Value::as_str).unwrap_or("");
        let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
        validate_scope(scope).map_err(|err| err.to_string())?;
        if !agent.scope_allowed(scope) {
            self.audit_log(
                "request_refused",
                Some(agent),
                scope,
                "",
                "scope_not_allowed",
            );
            return Err("scope is not allowed for this agent".to_string());
        }
        let path = args.get("path").and_then(Value::as_str).unwrap_or("");
        validate_secret_path(path).map_err(|err| err.to_string())?;
        if !agent.path_allowed(scope, path) {
            self.audit_log(
                "request_refused",
                Some(agent),
                scope,
                "",
                "path_not_allowed",
            );
            return Err("path is not allowed for this agent".to_string());
        }
        if reason.len() > 256 {
            return Err("reason is too long".to_string());
        }

        let raw_claims = args.get("claims").and_then(Value::as_object);
        let claims = validate_claims(raw_claims, path).map_err(|err| err.to_string())?;

        let now = self.clock.now();
        if !agent.allow(now) {
            self.audit_log("request_refused", Some(agent), scope, "", "rate_limited");
            return Err("rate limit: try again later".to_string());
        }
        if !agent.reserve() {
            self.audit_log(
                "request_refused",
                Some(agent),
                scope,
                "",
                "concurrency_limit",
            );
            return Err("too many pending requests for this agent".to_string());
        }

        let enrollment = tokio::fs::read_to_string(&agent.cfg.enrollment_token_file).await;
        let Ok(enrollment) = enrollment else {
            agent.release();
            return Err("read enrollment token file failed".to_string());
        };
        let request = ApprovalRequest {
            agent_id: agent.cfg.name.clone(),
            agent_token: SecretString::new(enrollment.trim().to_string()),
            reason: reason.to_string(),
            scope: scope.to_string(),
            claims: claims.clone(),
            requested_ttl_seconds: args
                .get("requested_ttl_seconds")
                .and_then(Value::as_f64)
                .filter(|value| *value > 0.0)
                .map(|value| value as u64),
        };
        let start = match agent.tier.approval.request_approval(request).await {
            Ok(start) => start,
            Err(_) => {
                agent.release();
                self.audit_log("request_failed", Some(agent), scope, "", "login_error");
                return Err("approval login failed".to_string());
            }
        };

        let now = self.clock.now();
        let expires = if start.expires_in_seconds == 0 {
            FALLBACK_EXPIRES_SECONDS
        } else {
            start.expires_in_seconds
        };
        let expires_at = now + Duration::from_secs(expires) + HANDLE_COLLECT_GRACE;
        let handle = random_handle()?;

        {
            let mut handles = lock(&self.handles);
            if handles.len() >= MAX_HANDLES {
                handles.retain(|_, entry| !entry.done);
            }
            if handles.len() >= MAX_HANDLES {
                drop(handles);
                agent.release();
                return Err("proxy handle store is full".to_string());
            }
            handles.insert(
                handle.clone(),
                HandleEntry::new(
                    agent.cfg.name.clone(),
                    scope.to_string(),
                    path.to_string(),
                    claims,
                    start.request_id,
                    start.poll_token,
                    now,
                    expires_at,
                ),
            );
        }
        self.audit_log("request", Some(agent), scope, &handle, "pending");
        Ok(json!({"handle": handle, "status": "pending"}))
    }

    /// Poll one approval handle.
    pub(crate) async fn tool_poll_approval(
        &self,
        agent: &AgentRuntime,
        args: &Map<String, Value>,
    ) -> ToolResult {
        let _ = self.expire_handles();
        let handle = args.get("handle").and_then(Value::as_str).unwrap_or("");
        let scope = {
            let handles = lock(&self.handles);
            let Some(entry) = handles.get(handle) else {
                return Err("handle not found".to_string());
            };
            if entry.agent != agent.cfg.name {
                return Err("handle not found".to_string());
            }
            entry.scope.clone()
        };

        if !agent.allow(self.clock.now()) {
            self.audit_log("poll_refused", Some(agent), &scope, handle, "rate_limited");
            return Err("rate limit: try again later".to_string());
        }

        let start = {
            let mut handles = lock(&self.handles);
            let Some(entry) = handles.get_mut(handle) else {
                return Err("handle not found".to_string());
            };
            if entry.agent != agent.cfg.name {
                return Err("handle not found".to_string());
            }
            entry.start_poll()
        };
        let (request_id, poll_token) = match start {
            PollStart::AlreadyDone(status) => {
                return Ok(json!({"handle": handle, "status": status.as_str()}));
            }
            PollStart::InFlight => return Err("poll already in progress".to_string()),
            PollStart::MissingToken => return Err("approval poll failed".to_string()),
            PollStart::Started {
                request_id,
                poll_token,
            } => (request_id, poll_token),
        };

        let poll_result = agent
            .tier
            .approval
            .poll_approval(&request_id, &poll_token)
            .await;
        let (outcome, release_slot) = {
            let mut handles = lock(&self.handles);
            let Some(entry) = handles.get_mut(handle) else {
                return Err("handle not found".to_string());
            };
            entry.finish_poll();
            match poll_result {
                Ok(response) => {
                    let was_done = entry.done;
                    let status = entry.apply_poll(response);
                    (Ok(status), !was_done && status.is_terminal())
                }
                Err(_) => (Err("approval poll failed".to_string()), false),
            }
        };
        if release_slot {
            agent.release();
        }
        match outcome {
            Ok(status) => {
                self.audit_log("poll", Some(agent), &scope, handle, status.as_str());
                Ok(json!({"handle": handle, "status": status.as_str()}))
            }
            Err(message) => Err(message),
        }
    }

    /// Execute one approved typed command.
    pub(crate) async fn tool_execute(
        &self,
        agent: &AgentRuntime,
        args: &Map<String, Value>,
    ) -> ToolResult {
        let _ = self.expire_handles();
        let handle = args.get("handle").and_then(Value::as_str).unwrap_or("");
        let (scope, url_claim, status, executed) = {
            let handles = lock(&self.handles);
            let Some(entry) = handles.get(handle) else {
                return Err("handle not found".to_string());
            };
            if entry.agent != agent.cfg.name {
                return Err("handle not found".to_string());
            }
            (
                entry.scope.clone(),
                entry.claims.get("url").cloned(),
                entry.status,
                entry.executed,
            )
        };
        if status != HandleStatus::Approved {
            self.audit_log(
                "execute_refused",
                Some(agent),
                &scope,
                handle,
                "not_approved",
            );
            return Err("handle is not approved".to_string());
        }
        if executed {
            self.audit_log(
                "execute_refused",
                Some(agent),
                &scope,
                handle,
                "already_executed",
            );
            return Err("handle was already executed".to_string());
        }
        let Some(config) = self.executors.get(&scope).cloned() else {
            self.audit_log(
                "execute_refused",
                Some(agent),
                &scope,
                handle,
                "executor_not_configured",
            );
            return Err("no executor configured for this scope".to_string());
        };
        let mut url = String::new();
        let mut claims = BTreeMap::new();
        let mut grant = None;
        match config.kind.as_str() {
            "curl" => {
                let Some(url_claim) = url_claim else {
                    self.audit_log(
                        "execute_refused",
                        Some(agent),
                        &scope,
                        handle,
                        "url_not_allowed",
                    );
                    return Err("url is not allowed".to_string());
                };
                if validate_curl_url(&url_claim, &config.allowed_hosts, config.allow_http).is_err()
                {
                    self.audit_log(
                        "execute_refused",
                        Some(agent),
                        &scope,
                        handle,
                        "url_not_allowed",
                    );
                    return Err("url is not allowed".to_string());
                }
                url = url_claim;
            }
            "ssh" => {
                let (claims_value, grant_value) = {
                    let handles = lock(&self.handles);
                    let Some(entry) = handles.get(handle) else {
                        return Err("handle not found".to_string());
                    };
                    (entry.claims.clone(), entry.grant.clone())
                };
                if validate_ssh_request(&config, &claims_value).is_err() {
                    self.audit_log(
                        "execute_refused",
                        Some(agent),
                        &scope,
                        handle,
                        "ssh_request_not_allowed",
                    );
                    return Err("ssh request is not allowed".to_string());
                }
                if agent.tier.credential.is_none() {
                    self.audit_log(
                        "execute_refused",
                        Some(agent),
                        &scope,
                        handle,
                        "no_credential_provider",
                    );
                    return Err("execute failed".to_string());
                }
                if grant_value.is_none() {
                    self.audit_log(
                        "execute_refused",
                        Some(agent),
                        &scope,
                        handle,
                        "missing_grant",
                    );
                    return Err("execute failed".to_string());
                }
                claims = claims_value;
                grant = grant_value;
            }
            _ => {
                self.audit_log(
                    "execute_refused",
                    Some(agent),
                    &scope,
                    handle,
                    "executor_not_configured",
                );
                return Err("executor kind is not supported".to_string());
            }
        }
        if !agent.allow(self.clock.now()) {
            self.audit_log(
                "execute_refused",
                Some(agent),
                &scope,
                handle,
                "rate_limited",
            );
            return Err("rate limit: try again later".to_string());
        }
        if !agent.reserve() {
            self.audit_log(
                "execute_refused",
                Some(agent),
                &scope,
                handle,
                "concurrency_limit",
            );
            return Err("too many pending requests for this agent".to_string());
        }
        {
            let mut handles = lock(&self.handles);
            let Some(entry) = handles.get_mut(handle) else {
                agent.release();
                return Err("handle not found".to_string());
            };
            if entry.status != HandleStatus::Approved {
                agent.release();
                self.audit_log(
                    "execute_refused",
                    Some(agent),
                    &scope,
                    handle,
                    "not_approved",
                );
                return Err("handle is not approved".to_string());
            }
            if entry.executed {
                agent.release();
                self.audit_log(
                    "execute_refused",
                    Some(agent),
                    &scope,
                    handle,
                    "already_executed",
                );
                return Err("handle was already executed".to_string());
            }
            entry.executed = true;
        }
        let credential = if config.kind == "ssh" {
            let Some(provider) = agent.tier.credential.as_ref() else {
                agent.release();
                return Err("execute failed".to_string());
            };
            let Some(grant) = grant else {
                agent.release();
                return Err("execute failed".to_string());
            };
            let credential_request = CredentialRequest {
                grant,
                scope: scope.clone(),
                path: config.credential_path.clone(),
                claims: claims.clone(),
            };
            match provider.resolve_credential(credential_request).await {
                Ok(credential) => Some(credential),
                Err(_) => {
                    agent.release();
                    self.audit_log("execute", Some(agent), &scope, handle, "credential_failed");
                    return Err("execute failed".to_string());
                }
            }
        } else {
            None
        };
        let request = ExecuteRequest {
            request_id: handle.to_string(),
            agent: agent.cfg.name.clone(),
            scope: scope.clone(),
            url,
            claims,
            credential,
        };
        let result = self.executor.execute(&config, &request).await;
        agent.release();
        let status_text = match result.status {
            TaskStatus::Success => "ok",
            TaskStatus::TimedOut => "timed_out",
            _ => "error",
        };
        self.audit_log("execute", Some(agent), &scope, handle, status_text);
        Ok(json!({
            "status": result.status,
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "stdout_truncated": result.stdout_truncated,
            "stderr_truncated": result.stderr_truncated,
            "duration_ms": result.duration_ms,
            "error": result.error,
        }))
    }

    /// Read one approved secret path.
    pub(crate) async fn tool_read_secret(
        &self,
        agent: &AgentRuntime,
        args: &Map<String, Value>,
    ) -> ToolResult {
        let _ = self.expire_handles();
        let handle = args.get("handle").and_then(Value::as_str).unwrap_or("");
        let path = args.get("path").and_then(Value::as_str).unwrap_or("");
        validate_secret_path(path).map_err(|err| err.to_string())?;

        let (scope, approved_path) = {
            let handles = lock(&self.handles);
            let Some(entry) = handles.get(handle) else {
                return Err("handle not found".to_string());
            };
            if entry.agent != agent.cfg.name {
                return Err("handle not found".to_string());
            }
            (entry.scope.clone(), entry.path.clone())
        };

        if !agent.allow(self.clock.now()) {
            self.audit_log(
                "read_secret_refused",
                Some(agent),
                &scope,
                handle,
                "rate_limited",
            );
            return Err("rate limit: try again later".to_string());
        }
        if path != approved_path {
            self.audit_log(
                "read_secret_refused",
                Some(agent),
                &scope,
                handle,
                "path_not_approved",
            );
            return Err(CoreError::PathMismatch.to_string());
        }
        if !agent.path_allowed(&scope, path) {
            self.audit_log(
                "read_secret_refused",
                Some(agent),
                &scope,
                handle,
                "path_not_allowed",
            );
            return Err(CoreError::PathNotAllowed.to_string());
        }

        let (grant, claims) = {
            let handles = lock(&self.handles);
            let Some(entry) = handles.get(handle) else {
                return Err("handle not found".to_string());
            };
            if entry.status != HandleStatus::Approved {
                return Err("handle is not approved".to_string());
            }
            let Some(grant) = entry.grant.clone() else {
                return Err("handle is not approved".to_string());
            };
            (grant, entry.claims.clone())
        };
        let Some(credentials) = agent.tier.credential.as_ref() else {
            self.audit_log(
                "read_secret_refused",
                Some(agent),
                &scope,
                handle,
                "no_credential_provider",
            );
            return Err("read secret failed".to_string());
        };
        let request = CredentialRequest {
            grant,
            scope: scope.clone(),
            path: path.to_string(),
            claims,
        };

        match credentials.resolve_credential(request).await {
            Ok(credential) => {
                self.audit_log("read_secret", Some(agent), &scope, handle, "ok");
                Ok(json!({"data": credential.into_value()}))
            }
            Err(_) => {
                self.audit_log("read_secret", Some(agent), &scope, handle, "error");
                Err("read secret failed".to_string())
            }
        }
    }
}

fn random_handle() -> Result<String, String> {
    let mut rng = OsRng;
    let mut raw = [0u8; 16];
    rng.fill_bytes(&mut raw);
    Ok(hex::encode(raw))
}
