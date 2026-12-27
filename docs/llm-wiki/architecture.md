# Architecture

This page describes the current repository and the target design.
See [diagrams.md](diagrams.md) for Mermaid JS views.

## Current alpha state

The Rust workspace holds these crates:

- `crates/proxyd-core`: synchronous types, handle state, provider traits, validation, task/result protocol, and minion Job manifest.
- `crates/proxyd-cmd`: master binary, config loading, tier construction, MCP adapter, HTTP/stdio serving, audit.
- `crates/proxyd-provider-openbao`: optional HTTP provider adapter behind the `openbao` Cargo feature.
- `crates/proxyd-minion`: one-shot worker that reads one task file, runs one command, and writes one bounded result JSON.
- `crates/proxyd-auditor`: logging OpenBao test provider that records sanitized requests.

The master speaks MCP over HTTP and stdio.
It maps one bearer credential or client certificate hash to one enrolled agent.
The MCP tools are `request_approval`, `poll_approval`, `read_secret`, and `execute`.
The alpha `execute` tool runs one configured typed curl or ssh request for an approved handle.
A curl URL comes from the approved `url` claim and must match an allowed authority.
HTTPS is the default.
Plain HTTP needs executor `allow_http` true and a matching `host:port` authority.
An ssh request uses approved `host`, `user`, and `command` claims.
The ssh key comes from the bound tier credential provider and goes to a short-lived private file.
SSH output streams to bounded readers for unknown total size.
The `local` approval provider owns pending requests, a review page, and NTFY/webhook notifications.
The approval listener is separate from the MCP and metrics listeners.
The config defines named approval tiers with a purpose and a strict provider pair.
The master selects one tier for each agent.
The agent cannot select or change the tier.
An agent without `approval_tier` uses `default_tier`.
See [approval tiers](../approval-tiers.md) for local tier details and diagrams.

The default build includes the OpenBao remote provider adapter.
A local tier has the `local` approval provider and no credential provider.
A remote tier pairs the `openbao` approval provider with the `openbao` credential provider.
The master refuses startup when tiers are missing, unknown, or badly paired.
A build without the `openbao` feature has no OpenBao dependency.
The master reads an enrollment token file for each agent.
The master asks the bound tier approval provider and polls for a decision.
The approved grant stays in the master.
The credential provider resolves the grant into the target credential.
A local tier refuses `read_secret` because it has no credential provider.
The OpenBao adapter calls OpenBao from the master process.
The OpenBao adapter requires HTTPS, or loopback HTTP, unless `allow_http` is true.
A remote tier failure does not fall back to a local tier.
The agent gets a generic failure without the failure reason.

`proxyd-core` holds a minion Job manifest template and catalog types.
`proxyd-minion` runs one verified task with bounded output and a hard timeout.
No code creates Jobs, manages a queue, collects minion results, or cleans up yet.
The minion Job template is an example only.

## Provider model

The core uses two provider interfaces:

- The approval and policy provider returns a decision and a short-lived grant.
- The credential provider resolves or exchanges the grant for a target credential.

The tier config pairs approval and credential providers for each named tier.
The master refuses startup when a tier is missing, unknown, or badly paired.
The `local` approval provider is built into `proxyd-cmd` and has no credential provider.
The OpenBao adapter is optional in the build and selected by a remote tier.
The OpenBao adapter maps agent records, scopes, claims, policies, and limits to the core contract.
The core does not import plugin code or require an OpenBao mount.
A plugin-free deployment can use the local tier for command scopes.
Secret reads need a remote tier with a credential provider.
Fake providers run the core in tests.
MCP is one adapter. HTTP and CLI adapters can follow.

The master holds approved grants and target credentials.
The minion gets one task and one short-lived credential.
The master deletes the credential after the command.
The agent gets only the handle and the bounded result.

## Minion lifecycle

1. The master receives an approved request and typed task.
2. The master creates one short-lived secret for the task and credential.
3. The master creates one Kubernetes Job with a hard deadline, resource limits, and network policy.
4. The minion starts once and reads one task and one credential.
5. The minion runs one command without a shell unless the type requires one.
6. The minion writes a bounded result and exits.
7. The master collects the result or exit status.
8. The master logs the result metadata and applies the output policy.
9. The master deletes the secret and Job after result, failure, or deadline.
10. A failed job does not retry with a spent credential. A new approval is needed.

## Skills and provider scopes

- A provider scope defines who may request the operation, required claims, policy, TTL, and token uses.
- `proxyd-cmd` config maps one provider scope to one typed executor.
- In the OpenBao adapter, the provider scope is an OpenBao scope.
- The agent cannot choose an image, type, or scope outside its grants.
- The approver sees the typed operation, exact command arguments, path, and claims.
- `proxyd-cmd` refuses a scope with no executor and an executor with no scope grant.

## Code map

| Path | Responsibility |
| --- | --- |
| `crates/proxyd-core/src/config.rs` | Typed core config, approval tiers, and minion types. |
| `crates/proxyd-core/src/handle.rs` | Handle lifecycle state machine. |
| `crates/proxyd-core/src/provider.rs` | Approval and credential provider traits. |
| `crates/proxyd-core/src/validation.rs` | Scope, path, and claim validation. |
| `crates/proxyd-core/src/minion.rs` | Scope-to-type mapping and Job template. |
| `crates/proxyd-core/src/task.rs` | Minion task and result types with validation. |
| `crates/proxyd-minion/src/lib.rs` | Bounded one-shot command execution and process cleanup. |
| `crates/proxyd-auditor/src/lib.rs` | Logging OpenBao test provider routes and request log. |
| `crates/proxyd-auditor/src/main.rs` | Test provider listener entrypoint. |
| `crates/proxyd-auditor/src/logging.rs` | JSON service log lines. |
| `crates/proxyd-auditor/src/metrics.rs` | Prometheus metrics and private router. |
| `crates/proxyd-core/src/metrics.rs` | Small Prometheus text format registry. |
| `crates/proxyd-cmd/src/approval.rs` | Local approval listener, review page, notifier chain, local provider. |
| `crates/proxyd-cmd/src/server.rs` | Agents, handles, rate limits, tool operations. |
| `crates/proxyd-cmd/src/providers.rs` | Tier construction, strict provider pairing, and shared approval UI wiring. |
| `crates/proxyd-cmd/src/mcp.rs` | MCP JSON-RPC, HTTP router, stdio server. |
| `crates/proxyd-cmd/src/config.rs` | Config file and secret permission checks. |
| `crates/proxyd-cmd/src/serve.rs` | HTTP, TLS, and metrics serving. |
| `crates/proxyd-cmd/src/audit.rs` | Structured audit lines. |
| `crates/proxyd-cmd/src/executor.rs` | Typed curl and ssh executors for approved handles. |
| `crates/proxyd-cmd/src/ssh.rs` | SSH claim validation, argv construction, and key extraction. |
| `crates/proxyd-cmd/src/logging.rs` | JSON service log lines. |
| `crates/proxyd-cmd/src/metrics.rs` | Prometheus metrics and private router. |
| `crates/proxyd-provider-openbao/src/lib.rs` | OpenBao settings, login, poll, and credential resolve client. |
| `tests/acceptance/blocked-actions.sh` | Manual live suite for blocked and passing actions. |
| `deploy/k3s/proxyd-cmd.yaml` | Example Deployment, Service, NetworkPolicy. |
| `deploy/k3s/minion/` | Example RBAC, NetworkPolicy, Job template. |

## Current limits

- The current alpha master speaks MCP only.
- The default build includes the OpenBao remote provider. The built-in local provider has no credential provider.
- The current executor runs in the master process.
- The alpha execute tool supports one curl executor.
- The local approval provider and NTFY/webhook notifiers support in-memory pending requests.
- The approval listener allows plain HTTP with config and has no TLS config yet.
- The remote OpenBao tier review page forwarding needs the plugin external-notification mode.
- No code creates Jobs, manages a queue, or collects minion results yet.
- The minion runtime is not connected to the master yet.
- No credential broker or output audit policy exists yet.
- No live k3s cluster has run the master or minion manifests.
- No real MCP client has verified interop.
