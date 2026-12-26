#!/bin/sh
set -eu

MCP_URL="${PROXYD_MCP_URL:-http://127.0.0.1:8471}"
AUDITOR_URL="${PROXYD_AUDITOR_URL:-http://127.0.0.1:8080}"
CMD_METRICS_URL="${PROXYD_CMD_METRICS_URL:-http://127.0.0.1:9091}"
AUDITOR_METRICS_URL="${PROXYD_AUDITOR_METRICS_URL:-http://127.0.0.1:9092}"
TOKEN="${PROXYD_TOKEN:-proxyd-compose-test-token}"

post() {
  curl -fsS -m 10 \
    -H "Authorization: Bearer $TOKEN" \
    -H "content-type: application/json" \
    -d "$1" \
    "$MCP_URL/mcp"
}

curl -fsS -m 10 "$MCP_URL/healthz" >/dev/null
curl -fsS -m 10 "$AUDITOR_URL/healthz" >/dev/null

post '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' >/dev/null

requested="$(post '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"request_approval","arguments":{"scope":"read","path":"secret/data/app","reason":"compose smoke test","claims":{"target":"compose-smoke"}}}}')"
handle="$(printf '%s' "$requested" | jq -er '.result.structuredContent.handle')"

polled="$(post "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"poll_approval\",\"arguments\":{\"handle\":\"$handle\"}}}")"
printf '%s' "$polled" | jq -e '.result.structuredContent.status == "approved"' >/dev/null

secret="$(post "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"read_secret\",\"arguments\":{\"handle\":\"$handle\",\"path\":\"secret/data/app\"}}}")"
printf '%s' "$secret" | jq -e '.result.structuredContent.data.data.value == "proxyd-auditor"' >/dev/null

requests="$(curl -fsS -m 10 "$AUDITOR_URL/requests")"
printf '%s' "$requests" | jq -e '
  (.requests | map(.request)) as $requests
  | ($requests | index("login")) != null
    and ($requests | index("poll")) != null
    and ($requests | index("secret")) != null
' >/dev/null
printf '%s' "$requests" | jq -c '.requests[]'

curl -fsS -m 10 "$CMD_METRICS_URL/metrics" |
  grep -q 'proxyd_cmd_mcp_tool_calls_total{tool="request_approval",outcome="ok"}'
curl -fsS -m 10 "$CMD_METRICS_URL/metrics" |
  grep -q 'proxyd_cmd_audit_events_total{event="read_secret",status="ok"}'
curl -fsS -m 10 "$AUDITOR_METRICS_URL/metrics" |
  grep -q 'proxyd_auditor_requests_total{request="secret",outcome="ok"}'

printf 'compose smoke test passed\n'
