# proxyd

`proxyd` is an approval-gated proxy suite for agents.
The first service is `proxyd-cmd`, an approval-gated command proxy daemon.
An agent submits one typed command request.
The daemon requests approval, brokers only the needed credential, runs one command in one one-shot minion, returns bounded output, and writes an audit record.
The agent never sees a token or credential.

Read [SECURITY.md](SECURITY.md) before you deploy it.
Read the [LLM wiki](docs/llm-wiki/README.md) for compact project context.

Run `proxyd-cmd` only on a private mesh or LAN.
Never put it on the open web.

## Current state

This repository is the Rust rewrite of the former `cmd-proxyd` Go baseline.
The current alpha code has these limits:

- The master speaks MCP only.
- Agents authenticate with a bearer credential or a pinned client certificate hash.
- The default build includes the OpenBao remote provider. The built-in local provider has no credential provider.
- The executor runs in the master process.
- The master runs configured typed curl and ssh executors for approved handles.
- The ssh executor resolves its key from the tier credential provider and streams bounded output.
- The master has a local approval provider, a shared review page, and NTFY/webhook notifications.
- The config defines named approval tiers with a purpose and a strict provider pair.
- The master selects one tier for each agent. An agent cannot select its tier.
- The minion runtime exists, but no code creates Jobs, manages a queue, or collects minion results yet.
- The Kubernetes Job queue and output logging policy are not built yet.

The OpenBao provider is optional in the build and in config.
The core uses provider-neutral approval and credential interfaces.
The local tier has no credential provider and cannot resolve secrets.
A fake provider pair runs the core in tests.
MCP is one adapter.
Read [approval tiers](docs/approval-tiers.md) for the tier model and diagrams.
The master runs one one-shot `proxyd-minion` Job for each command.
`proxyd-request` is a future service for general external requests.

## Workspace

| Path | Responsibility |
| --- | --- |
| `crates/proxyd-core/` | Synchronous types, handle state, provider traits, validation, audit rules. |
| `crates/proxyd-cmd/` | Master daemon, approval tiers, MCP adapter, config, HTTP/stdio serving. |
| `crates/proxyd-provider-openbao/` | Optional OpenBao HTTP provider adapter, enabled by the default `openbao` feature. |
| `crates/proxyd-minion/` | One-shot worker that runs one bounded command task. |
| `crates/proxyd-auditor/` | Logging OpenBao test provider for local and cluster tests. |
| `deploy/k3s/proxyd-cmd.yaml` | Example Deployment, Service, and NetworkPolicy. |
| `deploy/k3s/minion/` | Example RBAC, NetworkPolicy, and Job template. |
| `deploy/compose/` | Single-host Docker Compose test stack. |
| `deploy/README.md` | Deployment, config, image, and minion notes. |
| `docs/approval-tiers.md` | Approval tier model, local tier details, and diagrams. |
| `docs/llm-wiki/` | Compact architecture and diagram context. |

## Build and test

```fish
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --workspace --all-targets -- -D warnings
nix develop --command cargo test --workspace
```

Check the master without the OpenBao provider:

```fish
nix develop --command cargo check -p proxyd-cmd --no-default-features
```

Run the live process MCP test:

```fish
nix develop --command cargo test -p proxyd-cmd --test live_mcp
```

Run the test provider directly:

```fish
nix develop --command cargo run -p proxyd-auditor -- --listen 127.0.0.1:8080
```

Run the live blocked-action acceptance suite against a deployed stack:

```fish
env PROXYD_TOKEN_FILE=/path/to/token bash tests/acceptance/blocked-actions.sh
```

See [tests/acceptance/README.md](tests/acceptance/README.md).

Build the binaries and OCI images:

```fish
nix build
nix build .#proxyd-minion
nix build .#proxyd-auditor
nix build .#proxyd-cmd-image
nix build .#proxyd-auditor-image
```

## Deploy

Read [deploy/README.md](deploy/README.md).
It covers config, MCP tools, the OCI image, and the k3s examples.

The optional OpenBao plugin lives in [agent-proxyd/openbao-plugin-auth-approval](https://github.com/agent-proxyd/openbao-plugin-auth-approval).

## License

`proxyd` is licensed under AGPL-3.0-or-later.
See [LICENSE](LICENSE).
A commercial license is available from the project owner.
External contributions require the CLA in [CLA.md](CLA.md).
See [CONTRIBUTING.md](CONTRIBUTING.md).
