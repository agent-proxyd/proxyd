use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use axum_server::tls::TlsInfo;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower_http::timeout::TimeoutLayer;

use crate::error::{AppError, AppResult};
use crate::serve::READ_TIMEOUT;
use crate::server::{AgentRuntime, Server};

const MAX_MCP_BODY_BYTES: usize = 64 * 1024;
const MAX_STDIO_LINE_BYTES: usize = 64 * 1024;
const SERVER_NAME: &str = "proxyd-cmd";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build the HTTP router for health checks and MCP.
pub(crate) fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/healthz", axum::routing::get(healthz))
        .route("/mcp", post(mcp_post))
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            READ_TIMEOUT,
        ))
        .with_state(server)
}

async fn healthz() -> &'static str {
    "ok\n"
}

async fn mcp_post(
    State(server): State<Arc<Server>>,
    tls_info: Option<Extension<Arc<TlsInfo>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    let cert_agent = tls_info.as_ref().and_then(|extension| {
        extension
            .0
            .peer_certificates
            .first()
            .and_then(|der| server.authenticate_certificate(der))
    });
    let Some(agent) = cert_agent.or_else(|| server.authenticate(credential)) else {
        server.record_auth_refused();
        server.audit_log("auth_refused", None, "", "", "unauthorized");
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match server.handle_rpc(&agent, &body).await {
        None => StatusCode::ACCEPTED.into_response(),
        Some(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
    }
}

fn tool_defs() -> Value {
    let string = json!({"type": "string"});
    json!([
        {
            "name": "request_approval",
            "description": "Request human approval for one scope and one secret path. Returns a handle. Poll the handle for the decision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": string,
                    "path": string,
                    "reason": string,
                    "claims": {"type": "object"},
                    "requested_ttl_seconds": {"type": "number"},
                },
                "required": ["scope", "path", "reason"],
            },
        },
        {
            "name": "poll_approval",
            "description": "Poll one approval handle. Status is pending, approved, denied, or expired.",
            "inputSchema": {
                "type": "object",
                "properties": {"handle": string},
                "required": ["handle"],
            },
        },
        {
            "name": "read_secret",
            "description": "Read the one approved secret path for the handle. The token stays in the proxy.",
            "inputSchema": {
                "type": "object",
                "properties": {"handle": string, "path": string},
                "required": ["handle", "path"],
            },
        },
        {
            "name": "execute",
            "description": "Execute the typed command for one approved handle. The approved claims hold the command target. One handle allows one execution.",
            "inputSchema": {
                "type": "object",
                "properties": {"handle": string},
                "required": ["handle"],
            },
        },
    ])
}

fn rpc_result(id: Value, result: Value) -> Vec<u8> {
    let value = json!({"jsonrpc": "2.0", "id": id, "result": result});
    serde_json::to_vec(&value).unwrap_or_default()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Vec<u8> {
    let id = if id.is_null() { Value::Null } else { id };
    let value = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    });
    serde_json::to_vec(&value).unwrap_or_default()
}

fn bounded_method(method: &str) -> &'static str {
    match method {
        "initialize" => "initialize",
        "ping" => "ping",
        "tools/list" => "tools/list",
        "tools/call" => "tools/call",
        _ => "other",
    }
}

fn bounded_tool(name: &str) -> &'static str {
    match name {
        "request_approval" => "request_approval",
        "poll_approval" => "poll_approval",
        "read_secret" => "read_secret",
        "execute" => "execute",
        _ => "unknown",
    }
}

impl Server {
    /// Handle one MCP JSON-RPC message. Returns None for notifications.
    pub(crate) async fn handle_rpc(&self, agent: &AgentRuntime, raw: &[u8]) -> Option<Vec<u8>> {
        let value: Value = match serde_json::from_slice(raw) {
            Ok(value) => value,
            Err(_) => {
                self.record_mcp_request("invalid", "parse_error");
                return Some(rpc_error(Value::Null, -32700, "parse error"));
            }
        };
        let Some(object) = value.as_object() else {
            self.record_mcp_request("invalid", "parse_error");
            return Some(rpc_error(Value::Null, -32700, "parse error"));
        };
        let method = object.get("method").and_then(Value::as_str).unwrap_or("");
        let method_label = bounded_method(method);
        if !object.contains_key("id") {
            self.record_mcp_request(method_label, "notification");
            return None;
        }
        let id = object.get("id").cloned().unwrap_or(Value::Null);
        let params = object.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let version = match requested {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                    _ => "2025-03-26",
                };
                self.record_mcp_request("initialize", "ok");
                Some(rpc_result(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    }),
                ))
            }
            "ping" => {
                self.record_mcp_request("ping", "ok");
                Some(rpc_result(id, json!({})))
            }
            "tools/list" => {
                self.record_mcp_request("tools/list", "ok");
                Some(rpc_result(id, json!({"tools": tool_defs()})))
            }
            "tools/call" => {
                let empty = Map::new();
                let call = match &params {
                    Value::Object(object) => object,
                    Value::Null => &empty,
                    _ => {
                        self.record_mcp_request("tools/call", "invalid_params");
                        return Some(rpc_error(id, -32602, "invalid params"));
                    }
                };
                let name = call.get("name").and_then(Value::as_str).unwrap_or("");
                let empty_args = Map::new();
                let args = match call.get("arguments") {
                    None | Some(Value::Null) => &empty_args,
                    Some(Value::Object(object)) => object,
                    Some(_) => {
                        self.record_mcp_request("tools/call", "invalid_params");
                        return Some(rpc_error(id, -32602, "invalid params"));
                    }
                };
                let tool_label = bounded_tool(name);
                let outcome = match name {
                    "request_approval" => self.tool_request_approval(agent, args).await,
                    "poll_approval" => self.tool_poll_approval(agent, args).await,
                    "read_secret" => self.tool_read_secret(agent, args).await,
                    "execute" => self.tool_execute(agent, args).await,
                    _ => {
                        self.record_tool_call(tool_label, "error");
                        self.record_mcp_request("tools/call", "unknown_tool");
                        return Some(rpc_error(id, -32602, "unknown tool"));
                    }
                };
                let (result, outcome_label) = match outcome {
                    Err(message) => (
                        json!({
                            "isError": true,
                            "content": [{"type": "text", "text": message}],
                        }),
                        "error",
                    ),
                    Ok(out) => {
                        let text = serde_json::to_string(&out).unwrap_or_default();
                        (
                            json!({
                                "isError": false,
                                "structuredContent": out,
                                "content": [{"type": "text", "text": text}],
                            }),
                            "ok",
                        )
                    }
                };
                self.record_tool_call(tool_label, outcome_label);
                self.record_mcp_request("tools/call", outcome_label);
                Some(rpc_result(id, result))
            }
            _ => {
                self.record_mcp_request(method_label, "method_not_found");
                Some(rpc_error(id, -32601, "method not found"))
            }
        }
    }

    /// Serve MCP over stdin and stdout for one named local agent.
    pub(crate) async fn serve_stdio(&self, agent: Arc<AgentRuntime>) -> AppResult<()> {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut writer = tokio::io::stdout();
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line).await?;
            if read == 0 {
                break;
            }
            if line.len() > MAX_STDIO_LINE_BYTES {
                return Err(AppError::Message("stdio line is too long".to_string()));
            }
            let trimmed = line.as_slice().trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(response) = self.handle_rpc(&agent, trimmed).await {
                writer.write_all(&response).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }
}
