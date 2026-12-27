# Live acceptance suite

This suite checks proxyd behavior against a live MCP endpoint.
It is a manual fit-for-purpose check.
It is not part of `cargo test`.

The script tests blocked actions and passing actions.
It covers planned scopes without executor images.
It checks that unimplemented tools and scopes stay blocked.
It checks SSH host, user, and command validation.
It checks an SSH write and an SSH script execute are blocked before approval.
It checks the same handles pass after approval.
It checks one-shot execution and cleans up its remote files.

## Run

Set the endpoint settings and the agent bearer token.
Use a token file or the token environment variable.

```fish
set -lx PROXYD_MCP_URL https://proxyd.k.ser.ink/mcp
set -lx PROXYD_TOKEN_FILE /tmp/opencode/proxyd-bearer-token
set -lx PROXYD_SSH_HOST 10.11.15.16
set -lx PROXYD_SSH_USER brentano
bash tests/acceptance/blocked-actions.sh
```

Or pass the token directly:

```fish
env PROXYD_TOKEN=REPLACE_WITH_BEARER_TOKEN bash tests/acceptance/blocked-actions.sh
```

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROXYD_MCP_URL` | `https://proxyd.k.ser.ink/mcp` | Live MCP endpoint. |
| `PROXYD_TOKEN` / `PROXYD_TOKEN_FILE` | none | Agent bearer credential. One is required. |
| `PROXYD_SSH_HOST` | `10.11.15.16` | Target host for SSH tests. |
| `PROXYD_SSH_USER` | `brentano` | Target user for SSH tests. |
| `PROXYD_SSH_SCOPE` | `ssh` | SSH scope. |
| `PROXYD_SSH_PATH` | `ssh/opencode00` | Approved SSH path. |
| `PROXYD_READ_SCOPE` | `read` | Read scope without an executor. |
| `PROXYD_READ_PATH` | `secret/data/app` | Allowed read path. |
| `PROXYD_PLANNED_SCOPES` | `kubectl git kv-read priv-command` | Planned scopes expected to be blocked. |
| `PROXYD_PLANNED_TOOLS` | `write_file write kubectl git kv_read priv_command` | Planned tools expected to be absent. |
| `PROXYD_REMOTE_DIR` | `/tmp` | Writable remote directory for test files. |
| `PROXYD_RATE_LIMIT_SLEEP` | `65` | Seconds to wait before retrying one rate-limited call. |

## Expected current behavior

- `tools/list` exposes only `request_approval`, `poll_approval`, `read_secret`, and `execute`.
- Planned action tools are unknown.
- Planned scopes are refused with `scope is not allowed for this agent`.
- An approved `read` handle works for `read_secret` but not `execute`.
- SSH requests with a wrong host, wrong user, or missing command fail at execute.
- An approved SSH write and SSH script execute pass.
- A pending handle cannot execute.
- A consumed handle cannot execute again.
- A rate-limited call waits and retries once.
- Remote test files are removed at the end.

Update this suite when a planned action gains an executor image and becomes supported.

If a run stops between `request_approval` and `poll_approval`, the agent can hold a pending concurrency slot until the handle expires.
Wait for expiry or restart `proxyd-cmd` before running the suite again.
The live test agent should allow at least two pending requests for the blocked write and execute checks.
