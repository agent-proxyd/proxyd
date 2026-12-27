# LLM wiki

This directory holds compact project context for LLM agents.
Read this page first.
When code and docs disagree, trust the code and update the docs.

## Repository scope

`proxyd` is an approval-gated proxy suite for agents.
The first service is `proxyd-cmd`, an approval-gated command proxy daemon.
The current alpha code is the Rust rewrite of the former MCP proxy baseline.
The OpenBao plugin is one optional approval and policy provider adapter.
The plugin lives in `agent-proxyd/openbao-plugin-auth-approval`.

## Pages

- [architecture.md](architecture.md): current Rust workspace, tier model, minion lifecycle, and code map.
- [diagrams.md](diagrams.md): Mermaid JS MCP adapter, tier flow, local review flow, and planned minion flow.
- [approval-tiers.md](../approval-tiers.md): named approval tiers, local tier details, and diagrams.
- [auditor.md](auditor.md): logging OpenBao test provider for local and cluster tests.
- [SECURITY.md](../../SECURITY.md): threat model, limits, and reporting policy.
- [deploy/README.md](../../deploy/README.md): config, image, MCP tools, and minion notes.
- [README.md](../../README.md): project status, layout, build steps, and license.

## Source of truth

- Core code and tests: `crates/proxyd-core/`.
- Master code and tests: `crates/proxyd-cmd/`.
- Optional OpenBao provider: `crates/proxyd-provider-openbao/`.
- One-shot worker code and tests: `crates/proxyd-minion/`.
- Test provider code: `crates/proxyd-auditor/`.
- Task and result types: `crates/proxyd-core/src/task.rs`.
- Deployment examples: `deploy/`.
- Threat model and limits: `SECURITY.md`.
- License and contribution terms: `LICENSE`, `CONTRIBUTING.md`, `CLA.md`.
- Build, release, and toolchain: `flake.nix`, `.github/workflows/`.

## Working rules

- Read `AGENTS.md` before a code change.
- Write the test first and record red and green evidence.
- Run `cargo fmt --all -- --check`.
- Run `cargo clippy --workspace --all-targets -- -D warnings`.
- Run `cargo test --workspace`.
- Use Rust 1.100.1 through the Nix dev shell.
- Keep the core provider-neutral. The OpenBao plugin is optional.
- The agent never sees a token or credential.
- Bound every map, list, and string from a caller.
- Use `Assisted-by: <agent> (<harness>, <model>)` at the end of each GitHub post.
