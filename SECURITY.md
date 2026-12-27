# Security policy and threat model

Read this file before you deploy `proxyd-cmd`.
It states what `proxyd-cmd` protects and what it does not protect.

## Terms

- Agent: a program that submits a command request.
- Master: the `proxyd-cmd` daemon. It owns approval, queue, credentials, and audit.
- Minion: one short-lived worker for one command.
- Approval provider: a provider that returns a human decision and a grant.
- Credential provider: a provider that resolves a grant to a target credential.
- Capability token: a secret value that permits one action only.

## Current alpha limits

The current alpha code is the former MCP proxy.
The master maps one bearer credential to one enrolled agent.
The master holds each enrollment token.
A master compromise can impersonate each agent.
Each request still needs human approval.
The executor runs in the master process.
The minion Job manifest is a template only.
No live cluster has verified the manifests.
No real MCP client has verified interop.
The default build includes the OpenBao remote provider adapter.
The config defines named approval tiers with a purpose and a strict provider pair.
The master selects one tier for each agent.
The master refuses startup when a tier is missing, unknown, or badly paired.
A build without the `openbao` feature has no OpenBao dependency.

## Trust boundary

Each agent uses one bearer credential or one client certificate hash.
The master maps the bearer hash or leaf certificate DER hash to one agent in constant time.
A certificate agent needs a TLS listener and `client_ca_file`.
A bearer agent cannot use a client certificate hash and a certificate agent cannot use a bearer credential.
Duplicate credential and certificate hashes fail startup.
Identity never comes from tool arguments.
Each agent has allowed scopes and allowed path prefixes.
`auth`, `sys`, `identity`, and `cubbyhole` are always refused.
One agent cannot use another agent handle.
Each agent has a concurrency cap and a rate limit.
One poll may be in flight for each handle.
A handle expires at the approval timeout plus 5 minutes for collection.
Expiry clears stored grants and poll tokens.
The agent never sees an enrollment token, grant, or credential.

## Audit logs

The master writes JSON audit lines for auth, request, poll, and read events.
Each audit line has `time`, `level`, `service`, and `event` fields.
Startup and fatal messages are JSON lines with a `message` field.
Audit lines never write a token, credential, reason, or claim value.
Claim keys only.

## Approval tiers

The master selects one approval tier for each agent.
The agent cannot select or change the tier with tool arguments.
A local tier uses the `local` approval provider and no credential provider.
A local tier has no provider settings and no local secret files.
A remote tier pairs the `openbao` approval provider with the `openbao` credential provider.
A failed remote tier never falls back to a local tier.
The agent gets a generic failure without the tier failure reason.
A local tier cannot resolve secrets, so `read_secret` fails with a generic error.
The master refuses startup when a tier name, purpose, default tier, agent tier, or provider pair is bad.

## Approval listener

The approval listener is shared by proxyd-hosted approval tiers.
It is separate from the MCP listener and metrics listener.
It binds loopback by default.
Plain HTTP on a non-loopback bind needs `allow_plain_http`.
The approval listener has no TLS config yet.
TODO: Revisit approval listener TLS.
The review page shows the tier name and tier purpose.
The review page uses a random view token.
The decision endpoint uses a separate random action token.
The page escapes all caller text and configured tier text.
GET requests never change approval state.
A request accepts one decision.
Approval tokens expire with the request.
Pending local approvals live in memory only.
A restart cancels pending approvals.
Notifier logs hold no URL, token, prompt text, or secret value.
Only one primary notifier sends during normal operation.
A failed primary tries one configured fallback once.

## Execute

The master runs approved typed curl and ssh commands in its process.
Each execute call needs one approved handle for the same agent.
The agent cannot change the target after approval.
A curl target comes from the approved `url` claim.
The URL must match a configured authority.
An authority is a host name or `host:port`.
HTTPS is the default.
Plain HTTP needs `allow_http` true on the executor and a matching `host:port` authority.
Use plain HTTP only on a private mesh.
Curl runs without a shell and blocks redirects.
An ssh target comes from the approved `host`, `user`, and `command` claims.
The host must match `allowed_hosts` and the user must match `allowed_users`.
The master resolves the SSH key from the bound tier credential provider.
The agent allowed paths must not cover the ssh `credential_path`.
The key goes to a private temporary file and is deleted after the command.
The master runs ssh with strict host key checking, no password auth, no agent forwarding, no port forwarding, and no local command.
Output streams to configured bounds for unknown total size.
The command has bounded time and bounded stdout and stderr.
The handle allows one execution.
Audit records hold only event, tier, agent, scope, handle, and status.
Audit records never hold the URL, command text, output, or a credential.

## Metrics

Each service has a separate metrics listener on port 9091.
The default bind is loopback.
Metrics contain fixed counters and the build version only.
Metrics never hold a token, credential, reason, path, claim value, or handle.
Keep the metrics listener off public interfaces.

## Config and files

The config file holds no secret value.
It names secret files instead.
Secret files have ownership and mode checks.
The config file, its parent directory, and trusted files have ownership checks.
Provider adapters validate their own settings and trusted files.
Executor `allow_http` is false by default and permits plain HTTP only on allowed authorities.
SSH `known_hosts_file` is checked as a trusted file at config load.
SSH `credential_path` must not be under an agent allowed path.
The listener needs TLS or mTLS when the path needs it.
Plain HTTP needs a loopback listener or `allow_plain_http`.
A non-loopback plain listener needs a mesh-only network and a network policy.
The outbound client uses TLS 1.2 minimum and refuses redirects.

## Rust safety rules

The workspace forbids unsafe code.
Clippy denies `unwrap`, `expect`, `panic`, `todo`, and `unimplemented`.
Configuration parsing rejects unknown fields.
Secret types redact debug output and zeroize on drop.
Config and provider types stay explicitly typed.
The master bounds input, reply, handle, and line sizes.
The listener sets connection and request timeouts.

## Provider model

The core uses one approval and policy provider and one credential provider for each tier.
The tier config selects each provider by name and keeps a strict pair.
The master refuses startup when a tier or provider pair is missing or unknown.
The OpenBao plugin is one optional remote approval and policy provider.
The proxyd-auditor test provider can require one expected enrollment token hash.
The OpenBao adapter is optional in the build and selected by a remote tier.
The local approval provider is built into `proxyd-cmd` and has no credential provider.
The core does not import plugin code or require an OpenBao mount.
A plugin-free deployment can use the local tier for command scopes.
Secret reads need a remote tier with a credential provider.
The master holds approved grants and target credentials.
The minion gets one task and one short-lived credential.
The master deletes the credential after the command.
A failed job does not retry with a spent credential.
A new command needs a new approval.
The default output log records metadata only.
Full output storage needs a scope policy, encryption, retention, and access controls.

## Report a vulnerability

Use GitHub private vulnerability reporting for this repository.
It is enabled on the repository.
Do not open a public issue for a vulnerability.
Give steps that reproduce the problem.
Give the `proxyd-cmd` version and your deployment details.
We reply on the private report thread.
