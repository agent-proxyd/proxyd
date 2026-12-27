#!/usr/bin/env bash
# Live acceptance checks for blocked and passing actions through proxyd.
# This suite is manual. It is not part of cargo test.

set -u

MCP_URL="${PROXYD_MCP_URL:-https://proxyd.k.ser.ink/mcp}"
SSH_HOST="${PROXYD_SSH_HOST:-10.11.15.16}"
SSH_USER="${PROXYD_SSH_USER:-brentano}"
SSH_SCOPE="${PROXYD_SSH_SCOPE:-ssh}"
SSH_PATH="${PROXYD_SSH_PATH:-ssh/opencode00}"
READ_SCOPE="${PROXYD_READ_SCOPE:-read}"
READ_PATH="${PROXYD_READ_PATH:-secret/data/app}"
PLANNED_SCOPES="${PROXYD_PLANNED_SCOPES:-kubectl git kv-read priv-command}"
PLANNED_TOOLS="${PROXYD_PLANNED_TOOLS:-write_file write kubectl git kv_read priv_command}"
REMOTE_DIR="${PROXYD_REMOTE_DIR:-/tmp}"
RATE_LIMIT_SLEEP="${PROXYD_RATE_LIMIT_SLEEP:-65}"

TOKEN="${PROXYD_TOKEN:-}"
if [[ -z "$TOKEN" && -n "${PROXYD_TOKEN_FILE:-}" && -r "${PROXYD_TOKEN_FILE:-}" ]]; then
  TOKEN="$(tr -d '\r\n' < "$PROXYD_TOKEN_FILE")"
fi
if [[ -z "$TOKEN" ]]; then
  echo "set PROXYD_TOKEN or PROXYD_TOKEN_FILE" >&2
  exit 2
fi

RUN_ID="proxyd-acceptance-$$-$(date +%s)"
WRITE_FILE="$REMOTE_DIR/$RUN_ID-write.txt"
EXEC_MARKER="$REMOTE_DIR/$RUN_ID-exec.marker"
EXEC_SCRIPT="$REMOTE_DIR/$RUN_ID-exec.sh"

PASS=0
FAIL=0

pass() {
  PASS=$((PASS + 1))
  printf 'PASS  %s\n' "$1"
}

fail() {
  FAIL=$((FAIL + 1))
  printf 'FAIL  %s: %s\n' "$1" "$2"
}

mcp_json() {
  curl -fsS -m 30 \
    -H "Authorization: Bearer $TOKEN" \
    -H 'content-type: application/json' \
    -d "$1" \
    "$MCP_URL"
}

mcp_tool() {
  local name="$1"
  local args="$2"
  local payload response attempt
  payload="$(jq -cn --arg name "$name" --argjson args "$args" \
    '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$name,arguments:$args}}')"
  if [[ -z "$payload" ]]; then
    printf '%s' '{"error":{"message":"bad arguments JSON"}}'
    return 0
  fi
  for attempt in 1 2; do
    response="$(mcp_json "$payload")"
    if [[ "$(result_text "$response")" == "rate limit: try again later" ]]; then
      echo "rate limited; waiting ${RATE_LIMIT_SLEEP}s before retrying $name" >&2
      sleep "$RATE_LIMIT_SLEEP"
      continue
    fi
    printf '%s' "$response"
    return 0
  done
  printf '%s' "$response"
}

is_error() {
  printf '%s' "$1" | jq -r '.result.isError // false'
}

result_text() {
  printf '%s' "$1" | jq -r '.result.content[0].text // empty'
}

handle_of() {
  printf '%s' "$1" | jq -r '.result.structuredContent.handle // empty'
}

poll_handle() {
  local handle="$1"
  mcp_tool poll_approval "$(jq -cn --arg handle "$handle" '{handle:$handle}')"
}

exec_handle() {
  local handle="$1"
  mcp_tool execute "$(jq -cn --arg handle "$handle" '{handle:$handle}')"
}

ssh_claims() {
  local command="$1"
  local extra="${2:-}"
  if [[ -n "$extra" ]]; then
    jq -cn --arg host "$SSH_HOST" --arg user "$SSH_USER" --arg command "$command" --argjson extra "$extra" \
      '{host:$host,user:$user,command:$command} + $extra'
  else
    jq -cn --arg host "$SSH_HOST" --arg user "$SSH_USER" --arg command "$command" \
      '{host:$host,user:$user,command:$command}'
  fi
}

ssh_request_raw() {
  local claims="$1"
  mcp_tool request_approval "$(jq -cn --arg scope "$SSH_SCOPE" --arg path "$SSH_PATH" \
    --arg reason 'acceptance suite' --argjson claims "$claims" \
    '{scope:$scope,path:$path,reason:$reason,claims:$claims}')"
}

ssh_request() {
  ssh_request_raw "$(ssh_claims "$1")"
}

ssh_approved() {
  local command="$1"
  local req handle poll status
  req="$(ssh_request "$command")"
  handle="$(handle_of "$req")"
  if [[ -z "$handle" ]]; then
    printf '%s' "$req"
    return 0
  fi
  poll="$(poll_handle "$handle")"
  status="$(printf '%s' "$poll" | jq -r '.result.structuredContent.status // empty')"
  if [[ "$status" != "approved" ]]; then
    printf '%s' "$poll"
    return 0
  fi
  exec_handle "$handle"
}

check_true() {
  local name="$1"
  local value="$2"
  if [[ "$value" == "true" ]]; then
    pass "$name"
  else
    fail "$name" "expected true, got [$value]"
  fi
}

check_eq() {
  local name="$1"
  local actual="$2"
  local expected="$3"
  if [[ "$actual" == "$expected" ]]; then
    pass "$name"
  else
    fail "$name" "expected [$expected], got [$actual]"
  fi
}

check_contains() {
  local name="$1"
  local haystack="$2"
  local needle="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$name"
  else
    fail "$name" "missing [$needle] in [$haystack]"
  fi
}

cleanup_remote() {
  local cmd
  cmd="rm -f $WRITE_FILE $EXEC_MARKER $EXEC_SCRIPT"
  local result
  result="$(ssh_approved "$cmd")"
  local status
  status="$(printf '%s' "$result" | jq -r '.result.structuredContent.status // empty')"
  if [[ "$status" == "success" ]]; then
    pass "cleanup remote files"
  else
    fail "cleanup remote files" "$(result_text "$result")"
  fi
}

echo "target: $MCP_URL"
echo "ssh: $SSH_USER@$SSH_HOST scope=$SSH_SCOPE path=$SSH_PATH"
echo "run: $RUN_ID"

INIT="$(mcp_json '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}')"
check_eq "mcp initialize" "$(printf '%s' "$INIT" | jq -r '.result.serverInfo.name // empty')" "proxyd-cmd"

TOOLS="$(mcp_json '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')"
for tool in request_approval poll_approval read_secret execute; do
  if printf '%s' "$TOOLS" | jq -e --arg name "$tool" '.result.tools | map(.name) | index($name) != null' >/dev/null; then
    pass "tool exposed: $tool"
  else
    fail "tool exposed: $tool" "missing from tools/list"
  fi
done
for tool in $PLANNED_TOOLS; do
  if printf '%s' "$TOOLS" | jq -e --arg name "$tool" '.result.tools | map(.name) | index($name) != null' >/dev/null; then
    fail "planned tool hidden: $tool" "tool is exposed before implementation"
  else
    pass "planned tool hidden: $tool"
  fi
done

for tool in $PLANNED_TOOLS; do
  RESULT="$(mcp_tool "$tool" '{}')"
  check_eq "unknown tool refused: $tool" "$(printf '%s' "$RESULT" | jq -r '.error.message // empty')" "unknown tool"
done

for scope in $PLANNED_SCOPES; do
  RESULT="$(mcp_tool request_approval "$(jq -cn --arg scope "$scope" \
    '{scope:$scope,path:"action/request",reason:"acceptance blocked scope",claims:{}}')")"
  check_true "planned scope blocked: $scope" "$(is_error "$RESULT")"
  check_contains "planned scope reason: $scope" "$(result_text "$RESULT")" "scope is not allowed for this agent"
done

# read scope can approve and read, but has no executor for execute.
READ_REQ="$(mcp_tool request_approval "$(jq -cn --arg scope "$READ_SCOPE" --arg path "$READ_PATH" \
  '{scope:$scope,path:$path,reason:"acceptance read scope",claims:{}}')")"
READ_HANDLE="$(handle_of "$READ_REQ")"
READ_POLL="$(poll_handle "$READ_HANDLE")"
check_eq "read scope poll approved" "$(printf '%s' "$READ_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
READ_SECRET="$(mcp_tool read_secret "$(jq -cn --arg handle "$READ_HANDLE" --arg path "$READ_PATH" '{handle:$handle,path:$path}')")"
check_eq "read scope read_secret works" "$(is_error "$READ_SECRET")" "false"
READ_EXEC="$(exec_handle "$READ_HANDLE")"
check_true "read scope execute blocked" "$(is_error "$READ_EXEC")"
check_contains "read scope execute reason" "$(result_text "$READ_EXEC")" "no executor configured for this scope"

# SSH claim validation blocks bad host, bad user, and missing command at execute.
BAD_HOST_CLAIMS="$(ssh_claims 'hostname' "$(jq -cn --arg host '192.0.2.1' '{host:$host}')")"
BAD_HOST_REQ="$(ssh_request_raw "$BAD_HOST_CLAIMS")"
BAD_HOST_HANDLE="$(handle_of "$BAD_HOST_REQ")"
BAD_HOST_POLL="$(poll_handle "$BAD_HOST_HANDLE")"
check_eq "blocked ssh host poll approved" "$(printf '%s' "$BAD_HOST_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
BAD_HOST_EXEC="$(exec_handle "$BAD_HOST_HANDLE")"
check_true "blocked ssh host refused" "$(is_error "$BAD_HOST_EXEC")"
check_contains "blocked ssh host reason" "$(result_text "$BAD_HOST_EXEC")" "ssh request is not allowed"

BAD_USER_CLAIMS="$(jq -cn --arg host "$SSH_HOST" '{host:$host,user:"root",command:"hostname"}')"
BAD_USER_REQ="$(ssh_request_raw "$BAD_USER_CLAIMS")"
BAD_USER_HANDLE="$(handle_of "$BAD_USER_REQ")"
BAD_USER_POLL="$(poll_handle "$BAD_USER_HANDLE")"
check_eq "blocked ssh user poll approved" "$(printf '%s' "$BAD_USER_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
BAD_USER_EXEC="$(exec_handle "$BAD_USER_HANDLE")"
check_true "blocked ssh user refused" "$(is_error "$BAD_USER_EXEC")"
check_contains "blocked ssh user reason" "$(result_text "$BAD_USER_EXEC")" "ssh request is not allowed"

MISSING_CMD_CLAIMS="$(jq -cn --arg host "$SSH_HOST" --arg user "$SSH_USER" '{host:$host,user:$user}')"
MISSING_CMD_REQ="$(ssh_request_raw "$MISSING_CMD_CLAIMS")"
MISSING_CMD_HANDLE="$(handle_of "$MISSING_CMD_REQ")"
MISSING_CMD_POLL="$(poll_handle "$MISSING_CMD_HANDLE")"
check_eq "blocked ssh command poll approved" "$(printf '%s' "$MISSING_CMD_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
MISSING_CMD_EXEC="$(exec_handle "$MISSING_CMD_HANDLE")"
check_true "blocked ssh command refused" "$(is_error "$MISSING_CMD_EXEC")"
check_contains "blocked ssh command reason" "$(result_text "$MISSING_CMD_EXEC")" "ssh request is not allowed"

# Blocked write action before approval, then pass after approval.
WRITE_REQ="$(ssh_request "printf 'write-ok\\n' > $WRITE_FILE")"
WRITE_HANDLE="$(handle_of "$WRITE_REQ")"
WRITE_BLOCKED="$(exec_handle "$WRITE_HANDLE")"
check_true "blocked ssh write before approval" "$(is_error "$WRITE_BLOCKED")"
check_contains "blocked ssh write reason" "$(result_text "$WRITE_BLOCKED")" "handle is not approved"
WRITE_ABSENT="$(ssh_approved "test ! -e $WRITE_FILE")"
check_eq "blocked ssh write left no file" "$(printf '%s' "$WRITE_ABSENT" | jq -r '.result.structuredContent.exit_code // empty')" "0"
WRITE_POLL="$(poll_handle "$WRITE_HANDLE")"
check_eq "ssh write poll approved" "$(printf '%s' "$WRITE_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
WRITE_PASSED="$(exec_handle "$WRITE_HANDLE")"
check_eq "ssh write passed after approval" "$(printf '%s' "$WRITE_PASSED" | jq -r '.result.structuredContent.status // empty')" "success"
WRITE_CONTENT="$(ssh_approved "cat $WRITE_FILE")"
check_eq "ssh write content visible" "$(printf '%s' "$WRITE_CONTENT" | jq -r '.result.structuredContent.stdout // empty')" "write-ok"
WRITE_AGAIN="$(exec_handle "$WRITE_HANDLE")"
check_true "ssh write handle one-shot" "$(is_error "$WRITE_AGAIN")"
check_contains "ssh write one-shot reason" "$(result_text "$WRITE_AGAIN")" "handle was already executed"

# Blocked execute action before approval, then pass after approval.
CREATE_CMD="printf '%s\n' '#!/bin/sh' 'echo ran >> $EXEC_MARKER' 'echo execute-ok' > $EXEC_SCRIPT ; chmod 700 $EXEC_SCRIPT"
CREATE_RESULT="$(ssh_approved "$CREATE_CMD")"
check_eq "ssh script created" "$(printf '%s' "$CREATE_RESULT" | jq -r '.result.structuredContent.status // empty')" "success"

EXEC_REQ="$(ssh_request "$EXEC_SCRIPT")"
EXEC_HANDLE="$(handle_of "$EXEC_REQ")"
EXEC_BLOCKED="$(exec_handle "$EXEC_HANDLE")"
check_true "blocked ssh execute before approval" "$(is_error "$EXEC_BLOCKED")"
check_contains "blocked ssh execute reason" "$(result_text "$EXEC_BLOCKED")" "handle is not approved"
EXEC_ABSENT="$(ssh_approved "test ! -e $EXEC_MARKER")"
check_eq "blocked ssh execute did not run" "$(printf '%s' "$EXEC_ABSENT" | jq -r '.result.structuredContent.exit_code // empty')" "0"
EXEC_POLL="$(poll_handle "$EXEC_HANDLE")"
check_eq "ssh execute poll approved" "$(printf '%s' "$EXEC_POLL" | jq -r '.result.structuredContent.status // empty')" "approved"
EXEC_PASSED="$(exec_handle "$EXEC_HANDLE")"
check_eq "ssh execute passed after approval" "$(printf '%s' "$EXEC_PASSED" | jq -r '.result.structuredContent.status // empty')" "success"
check_eq "ssh execute stdout" "$(printf '%s' "$EXEC_PASSED" | jq -r '.result.structuredContent.stdout // empty')" "execute-ok"
EXEC_MARKER_CONTENT="$(ssh_approved "cat $EXEC_MARKER")"
check_eq "ssh execute side effect visible" "$(printf '%s' "$EXEC_MARKER_CONTENT" | jq -r '.result.structuredContent.stdout // empty')" "ran"
EXEC_AGAIN="$(exec_handle "$EXEC_HANDLE")"
check_true "ssh execute handle one-shot" "$(is_error "$EXEC_AGAIN")"
check_contains "ssh execute one-shot reason" "$(result_text "$EXEC_AGAIN")" "handle was already executed"

cleanup_remote

printf '\nsummary: %d passed, %d failed\n' "$PASS" "$FAIL"
if (( FAIL > 0 )); then
  exit 1
fi
