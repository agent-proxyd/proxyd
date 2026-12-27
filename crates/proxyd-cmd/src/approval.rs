//! Local human approval listener, review page, and notification chain.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use proxyd_core::{
    ApprovalConfig, ApprovalProvider, ApprovalRequest, ApprovalStart, Config, HandleStatus,
    NotificationConfig, NtfyConfig, PollResponse, ProviderError, SecretString, WebhookConfig,
};
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::redirect::Policy;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tower_http::timeout::TimeoutLayer;

use crate::error::{AppError, AppResult};
use crate::logging::log_event;
use crate::serve::READ_TIMEOUT;

const MAX_PENDING: usize = 256;
const MAX_DECISION_BODY_BYTES: usize = 16 * 1024;
const NOTIFY_TIMEOUT_SECONDS: u64 = 10;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random_token() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

fn token_matches(expected: &str, actual: &str) -> bool {
    expected.len() == actual.len() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
}

#[derive(Debug, Clone)]
struct ApprovalRecord {
    poll_token: String,
    review_id: String,
    view_token: String,
    action_token: String,
    tier: String,
    tier_purpose: String,
    agent: String,
    scope: String,
    path: String,
    reason: String,
    claims: BTreeMap<String, String>,
    expires_at: Instant,
    status: HandleStatus,
    grant: Option<SecretString>,
}

impl ApprovalRecord {
    fn refresh(&mut self, now: Instant) {
        if self.status == HandleStatus::Pending && now > self.expires_at {
            self.status = HandleStatus::Expired;
            self.grant = None;
        }
    }
}

#[derive(Debug, Default)]
struct UiState {
    by_request: BTreeMap<String, ApprovalRecord>,
    by_review: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct ApprovalUi {
    config: ApprovalConfig,
    notifier: Option<NotifierChain>,
    state: Mutex<UiState>,
}

#[derive(Debug)]
struct ApprovalPrompt {
    review_id: String,
    tier: String,
    tier_purpose: String,
    agent: String,
    scope: String,
    path: String,
    reason: String,
    claims: BTreeMap<String, String>,
    review_url: String,
    decision_url: String,
    action_token: String,
}

impl ApprovalPrompt {
    fn action_body(&self, action: &str) -> Value {
        json!({"action": action, "token": self.action_token})
    }

    fn message_text(&self) -> String {
        let mut message = format!(
            "Tier: {}\nPurpose: {}\nAgent: {}\nScope: {}\nPath: {}\nReason: {}\n",
            self.tier, self.tier_purpose, self.agent, self.scope, self.path, self.reason
        );
        for (key, value) in &self.claims {
            message.push_str(&format!("Claim {key}: {value}\n"));
        }
        message
    }
}

#[derive(Debug)]
enum Notifier {
    Ntfy(NtfyNotifier),
    Webhook(WebhookNotifier),
}

impl Notifier {
    fn name(&self) -> &'static str {
        match self {
            Self::Ntfy(_) => "ntfy",
            Self::Webhook(_) => "webhook",
        }
    }

    async fn send(&self, prompt: &ApprovalPrompt) -> Result<(), &'static str> {
        match self {
            Self::Ntfy(notifier) => notifier.send(prompt).await,
            Self::Webhook(notifier) => notifier.send(prompt).await,
        }
    }
}

#[derive(Debug)]
struct NotifierChain {
    primary: Notifier,
    fallback: Option<Notifier>,
}

impl NotifierChain {
    async fn send(&self, prompt: &ApprovalPrompt) -> Result<(), &'static str> {
        match self.primary.send(prompt).await {
            Ok(()) => {
                log_event(
                    "info",
                    "approval_notify",
                    "approval notification sent",
                    &[
                        ("notifier", self.primary.name()),
                        ("role", "primary"),
                        ("outcome", "sent"),
                        ("reason", ""),
                        ("tier", prompt.tier.as_str()),
                    ],
                );
                Ok(())
            }
            Err(reason) => {
                log_event(
                    "warn",
                    "approval_notify",
                    "approval notification failed",
                    &[
                        ("notifier", self.primary.name()),
                        ("role", "primary"),
                        ("outcome", "failed"),
                        ("reason", reason),
                        ("tier", prompt.tier.as_str()),
                    ],
                );
                let Some(fallback) = &self.fallback else {
                    return Err(reason);
                };
                log_event(
                    "info",
                    "approval_notify_fallback",
                    "trying fallback notifier",
                    &[
                        ("notifier", fallback.name()),
                        ("tier", prompt.tier.as_str()),
                    ],
                );
                match fallback.send(prompt).await {
                    Ok(()) => {
                        log_event(
                            "info",
                            "approval_notify",
                            "approval notification sent",
                            &[
                                ("notifier", fallback.name()),
                                ("role", "fallback"),
                                ("outcome", "sent"),
                                ("reason", ""),
                                ("tier", prompt.tier.as_str()),
                            ],
                        );
                        Ok(())
                    }
                    Err(reason) => {
                        log_event(
                            "error",
                            "approval_notify",
                            "fallback approval notification failed",
                            &[
                                ("notifier", fallback.name()),
                                ("role", "fallback"),
                                ("outcome", "failed"),
                                ("reason", reason),
                                ("tier", prompt.tier.as_str()),
                            ],
                        );
                        Err(reason)
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct NtfyNotifier {
    url: String,
    topic: String,
    token: Option<String>,
    priority: i64,
    client: reqwest::Client,
}

impl NtfyNotifier {
    async fn send(&self, prompt: &ApprovalPrompt) -> Result<(), &'static str> {
        let approve =
            serde_json::to_string(&prompt.action_body("approve")).map_err(|_| "encode_failed")?;
        let deny =
            serde_json::to_string(&prompt.action_body("deny")).map_err(|_| "encode_failed")?;
        let payload = json!({
            "topic": self.topic,
            "title": format!("Approval request for {}", prompt.agent),
            "message": prompt.message_text(),
            "priority": self.priority,
            "click": prompt.review_url,
            "actions": [
                {
                    "action": "http",
                    "label": "Approve",
                    "url": prompt.decision_url,
                    "method": "POST",
                    "headers": {"Content-Type": "application/json"},
                    "body": approve,
                    "clear": true
                },
                {
                    "action": "http",
                    "label": "Deny",
                    "url": prompt.decision_url,
                    "method": "POST",
                    "headers": {"Content-Type": "application/json"},
                    "body": deny,
                    "clear": true
                },
                {
                    "action": "view",
                    "label": "Review",
                    "url": prompt.review_url,
                    "clear": false
                }
            ]
        });
        let mut request = self.client.post(format!("{}/", self.url)).json(&payload);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|_| "request_failed")?;
        if !response.status().is_success() {
            return Err("http_status");
        }
        Ok(())
    }
}

#[derive(Debug)]
struct WebhookNotifier {
    url: String,
    token: Option<String>,
    client: reqwest::Client,
}

impl WebhookNotifier {
    async fn send(&self, prompt: &ApprovalPrompt) -> Result<(), &'static str> {
        let payload = json!({
            "id": prompt.review_id,
            "tier": prompt.tier,
            "tier_purpose": prompt.tier_purpose,
            "agent": prompt.agent,
            "scope": prompt.scope,
            "path": prompt.path,
            "reason": prompt.reason,
            "claims": prompt.claims,
            "review_url": prompt.review_url,
            "approve": {
                "url": prompt.decision_url,
                "method": "POST",
                "body": prompt.action_body("approve")
            },
            "deny": {
                "url": prompt.decision_url,
                "method": "POST",
                "body": prompt.action_body("deny")
            }
        });
        let mut request = self.client.post(&self.url).json(&payload);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|_| "request_failed")?;
        if !response.status().is_success() {
            return Err("http_status");
        }
        Ok(())
    }
}

fn read_token_file(path: &str) -> AppResult<Option<String>> {
    if path.is_empty() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|_| AppError::Message("read notifier token file failed".to_string()))?;
    let token = raw.trim();
    if token.is_empty() {
        return Err(AppError::Message(
            "notifier token file is empty".to_string(),
        ));
    }
    Ok(Some(token.to_string()))
}

fn notifier_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(NOTIFY_TIMEOUT_SECONDS))
        .build()
        .map_err(|_| AppError::Message("build notifier HTTP client failed".to_string()))
}

fn build_ntfy(config: &NtfyConfig) -> AppResult<Notifier> {
    Ok(Notifier::Ntfy(NtfyNotifier {
        url: config.url.trim_end_matches('/').to_string(),
        topic: config.topic.clone(),
        token: read_token_file(&config.token_file)?,
        priority: if config.priority == 0 {
            4
        } else {
            config.priority
        },
        client: notifier_client()?,
    }))
}

fn build_webhook(config: &WebhookConfig) -> AppResult<Notifier> {
    Ok(Notifier::Webhook(WebhookNotifier {
        url: config.url.clone(),
        token: read_token_file(&config.token_file)?,
        client: notifier_client()?,
    }))
}

fn build_notifier_chain(config: &NotificationConfig) -> AppResult<Option<NotifierChain>> {
    if config.primary.is_empty() {
        return Ok(None);
    }
    let primary = match config.primary.as_str() {
        "ntfy" => build_ntfy(&config.ntfy)?,
        "webhook" => build_webhook(&config.webhook)?,
        _ => {
            return Err(AppError::Message(
                "unknown approval primary notifier".to_string(),
            ))
        }
    };
    let fallback = match config.fallback.as_str() {
        "" => None,
        "ntfy" => Some(build_ntfy(&config.ntfy)?),
        "webhook" => Some(build_webhook(&config.webhook)?),
        _ => {
            return Err(AppError::Message(
                "unknown approval fallback notifier".to_string(),
            ))
        }
    };
    Ok(Some(NotifierChain { primary, fallback }))
}

/// Build the shared approval UI and notifier chain when an approval listener exists.
pub(crate) fn build_approval_ui(cfg: &Config) -> AppResult<Option<Arc<ApprovalUi>>> {
    if cfg.approval.listen.is_empty() {
        return Ok(None);
    }
    let notifier = build_notifier_chain(&cfg.approval.notification)?;
    Ok(Some(Arc::new(ApprovalUi {
        config: cfg.approval.clone(),
        notifier,
        state: Mutex::new(UiState::default()),
    })))
}

impl ApprovalUi {
    fn public_url(&self) -> &str {
        self.config.public_url.trim_end_matches('/')
    }

    fn record_prompt(&self, record: &ApprovalRecord) -> ApprovalPrompt {
        ApprovalPrompt {
            review_id: record.review_id.clone(),
            tier: record.tier.clone(),
            tier_purpose: record.tier_purpose.clone(),
            agent: record.agent.clone(),
            scope: record.scope.clone(),
            path: record.path.clone(),
            reason: record.reason.clone(),
            claims: record.claims.clone(),
            review_url: format!(
                "{}/approval/{}?token={}",
                self.public_url(),
                record.review_id,
                record.view_token
            ),
            decision_url: format!(
                "{}/approval/{}/decision",
                self.public_url(),
                record.review_id
            ),
            action_token: record.action_token.clone(),
        }
    }

    async fn create_local(
        &self,
        request: ApprovalRequest,
        tier: &str,
        tier_purpose: &str,
    ) -> Result<ApprovalStart, ProviderError> {
        let now = Instant::now();
        let timeout = self.config.effective_timeout_seconds();
        let (request_id, poll_token, prompt) = {
            let mut state = lock(&self.state);
            state.by_request.retain(|_, record| {
                record.refresh(now);
                record.status == HandleStatus::Pending
                    || now.saturating_duration_since(record.expires_at) < Duration::from_secs(30)
            });
            let stale_reviews: Vec<String> = state
                .by_review
                .iter()
                .filter(|(_, request_id)| !state.by_request.contains_key(*request_id))
                .map(|(review_id, _)| review_id.clone())
                .collect();
            for review_id in stale_reviews {
                state.by_review.remove(&review_id);
            }
            if state.by_request.len() >= MAX_PENDING {
                return Err(ProviderError::Setup("approval store is full".to_string()));
            }
            let request_id = random_token();
            let poll_token = random_token();
            let review_id = random_token();
            let view_token = random_token();
            let action_token = random_token();
            let path = request.claims.get("path").cloned().unwrap_or_default();
            let record = ApprovalRecord {
                poll_token: poll_token.clone(),
                review_id: review_id.clone(),
                view_token,
                action_token,
                tier: tier.to_string(),
                tier_purpose: tier_purpose.to_string(),
                agent: request.agent_id,
                scope: request.scope,
                path,
                reason: request.reason,
                claims: request.claims,
                expires_at: now + Duration::from_secs(timeout),
                status: HandleStatus::Pending,
                grant: None,
            };
            let prompt = self.record_prompt(&record);
            state.by_request.insert(request_id.clone(), record);
            state.by_review.insert(review_id, request_id.clone());
            (request_id, poll_token, prompt)
        };
        if let Some(notifier) = &self.notifier {
            if notifier.send(&prompt).await.is_err() {
                let mut state = lock(&self.state);
                state.by_request.remove(&request_id);
                state.by_review.remove(&prompt.review_id);
                return Err(ProviderError::LoginFailed);
            }
        }
        Ok(ApprovalStart {
            request_id,
            poll_token: SecretString::new(poll_token),
            expires_in_seconds: timeout,
        })
    }

    fn poll_local(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        let now = Instant::now();
        let mut state = lock(&self.state);
        let Some(record) = state.by_request.get_mut(request_id) else {
            return Err(ProviderError::PollFailed);
        };
        if !token_matches(&record.poll_token, poll_token.expose()) {
            return Err(ProviderError::PollFailed);
        }
        record.refresh(now);
        Ok(PollResponse {
            status: record.status,
            grant: record.grant.clone(),
        })
    }

    fn view(&self, review_id: &str, token: &str) -> Option<String> {
        let now = Instant::now();
        let mut state = lock(&self.state);
        let request_id = state.by_review.get(review_id)?.clone();
        let record = state.by_request.get_mut(&request_id)?;
        if !token_matches(&record.view_token, token) {
            return None;
        }
        record.refresh(now);
        Some(render_page(record, now))
    }

    fn decide(
        &self,
        review_id: &str,
        action: &str,
        token: &str,
    ) -> Result<DecisionOutcome, DecisionError> {
        let now = Instant::now();
        let mut state = lock(&self.state);
        let Some(request_id) = state.by_review.get(review_id).cloned() else {
            return Err(DecisionError::NotFound);
        };
        let Some(record) = state.by_request.get_mut(&request_id) else {
            return Err(DecisionError::NotFound);
        };
        if !token_matches(&record.action_token, token) {
            return Err(DecisionError::Forbidden);
        }
        let action = match action {
            "approve" => HandleStatus::Approved,
            "deny" => HandleStatus::Denied,
            _ => return Err(DecisionError::BadRequest),
        };
        record.refresh(now);
        if record.status == HandleStatus::Pending {
            record.status = action;
            if action == HandleStatus::Approved {
                record.grant = Some(SecretString::new(random_token()));
            }
        }
        Ok(DecisionOutcome {
            html: render_page(record, now),
        })
    }

    pub(crate) fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/healthz", get(healthz))
            .route("/approval/{id}", get(review_page))
            .route("/approval/{id}/decision", post(decision_post))
            .layer(DefaultBodyLimit::max(MAX_DECISION_BODY_BYTES))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                READ_TIMEOUT,
            ))
            .with_state(Arc::clone(self))
    }
}

struct DecisionOutcome {
    html: String,
}

enum DecisionError {
    NotFound,
    Forbidden,
    BadRequest,
}

async fn healthz() -> &'static str {
    "ok\n"
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::HeaderName::from_static("content-security-policy"),
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

async fn review_page(
    State(ui): State<Arc<ApprovalUi>>,
    AxumPath(review_id): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(token) = query.get("token") else {
        return html_response(StatusCode::NOT_FOUND, "not found".to_string());
    };
    match ui.view(&review_id, token) {
        Some(html) => html_response(StatusCode::OK, html),
        None => html_response(StatusCode::NOT_FOUND, "not found".to_string()),
    }
}

async fn decision_post(
    State(ui): State<Arc<ApprovalUi>>,
    AxumPath(review_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((action, token)) = parse_decision(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        &body,
    ) else {
        return html_response(StatusCode::BAD_REQUEST, "bad request".to_string());
    };
    match ui.decide(&review_id, &action, &token) {
        Ok(outcome) => html_response(StatusCode::OK, outcome.html),
        Err(DecisionError::NotFound) => {
            html_response(StatusCode::NOT_FOUND, "not found".to_string())
        }
        Err(DecisionError::Forbidden) => {
            html_response(StatusCode::FORBIDDEN, "forbidden".to_string())
        }
        Err(DecisionError::BadRequest) => {
            html_response(StatusCode::BAD_REQUEST, "bad request".to_string())
        }
    }
}

fn parse_decision(content_type: Option<&str>, body: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(body).ok()?;
    if content_type.is_some_and(|value| value.starts_with("application/json")) {
        let value: Value = serde_json::from_str(text).ok()?;
        return Some((
            value.get("action")?.as_str()?.to_string(),
            value.get("token")?.as_str()?.to_string(),
        ));
    }
    let mut action = None;
    let mut token = None;
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "action" => action = Some(value.to_string()),
            "token" => token = Some(value.to_string()),
            _ => {}
        }
    }
    Some((action?, token?))
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_page(record: &ApprovalRecord, now: Instant) -> String {
    let status_label = match record.status {
        HandleStatus::Pending => "Pending",
        HandleStatus::Approved => "Approved",
        HandleStatus::Denied => "Denied",
        HandleStatus::Expired => "Expired",
    };
    let mut claims = String::new();
    for (key, value) in &record.claims {
        claims.push_str(&format!(
            "<tr><th>{}</th><td>{}</td></tr>",
            escape_html(key),
            escape_html(value)
        ));
    }
    let remaining = record.expires_at.saturating_duration_since(now).as_secs();
    let action = if record.status == HandleStatus::Pending {
        format!(
            "<form method=\"post\" action=\"/approval/{}/decision\">\
             <input type=\"hidden\" name=\"token\" value=\"{}\">\
             <button name=\"action\" value=\"approve\">Approve</button>\
             <button name=\"action\" value=\"deny\">Deny</button>\
             </form>",
            escape_html(&record.review_id),
            escape_html(&record.action_token)
        )
    } else {
        format!(
            "<p class=\"status\">This request is <strong>{}</strong>.</p>",
            status_label
        )
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <title>proxyd approval · {}</title>\
         <style>body{{font-family:system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;line-height:1.4}}\
         table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:.35rem;border-bottom:1px solid #ddd;vertical-align:top}}\
         .caller{{background:#fff7e6;border:1px solid #f0c36d;padding:1rem;border-radius:.4rem}}\
         button{{font-size:1rem;padding:.6rem 1.2rem;margin:.5rem .5rem .5rem 0}}</style></head>\
         <body><h1>Approval request</h1>\
         <p class=\"status\">Status: <strong>{}</strong> · expires in {}s</p>\
         <table><tr><th>Tier</th><td>{}</td></tr>\
         <tr><th>Tier purpose</th><td>{}</td></tr>\
         <tr><th>Agent</th><td>{}</td></tr>\
         <tr><th>Scope</th><td>{}</td></tr>\
         <tr><th>Path</th><td>{}</td></tr></table>\
         <h2>Unverified caller text</h2>\
         <div class=\"caller\"><p><strong>Reason:</strong> {}</p>\
         <table>{}</table></div>\
         {}</body></html>",
        status_label,
        status_label,
        remaining,
        escape_html(&record.tier),
        escape_html(&record.tier_purpose),
        escape_html(&record.agent),
        escape_html(&record.scope),
        escape_html(&record.path),
        escape_html(&record.reason),
        claims,
        action
    )
}

#[derive(Debug)]
pub(crate) struct LocalApprovalProvider {
    ui: Arc<ApprovalUi>,
    tier_name: String,
    tier_purpose: String,
}

impl LocalApprovalProvider {
    pub(crate) fn new(ui: Arc<ApprovalUi>, tier_name: &str, tier_purpose: &str) -> Self {
        Self {
            ui,
            tier_name: tier_name.to_string(),
            tier_purpose: tier_purpose.to_string(),
        }
    }
}

#[async_trait]
impl ApprovalProvider for LocalApprovalProvider {
    async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        self.ui
            .create_local(request, &self.tier_name, &self.tier_purpose)
            .await
    }

    async fn poll_approval(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        self.ui.poll_local(request_id, poll_token)
    }
}
