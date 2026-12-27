# proxyd-cmd deployment

For a single-host Docker Compose test stack, read [compose/README.md](compose/README.md).

`proxyd-cmd` is the approval-gated command proxy daemon.
The current alpha adapter speaks MCP.
MCP is the Model Context Protocol.
It is a separate process. It is not an OpenBao plugin.
Agents call tools over MCP.
The master requests human approval through an approval provider.
The OpenBao plugin is the first optional remote provider adapter.
The default alpha build includes the OpenBao adapter.
The config defines named approval tiers.
The master selects one tier for each agent.
The master spends the approved grant itself.
The agent never sees an enrollment token, grant, or credential.

Run `proxyd-cmd` on the Nebula mesh only.
Never put it on the open web.
OpenBao also stays on the mesh only.

## Tools

- `request_approval` starts one approval request.
  Give a scope, a secret path, a reason, and optional claims.
  The proxy adds the path as a claim for the approver.
  The path must be under an allowed prefix of the scope.
  It returns a handle and a pending status.
- `poll_approval` polls one handle.
  One poll may be in flight for each handle.
  Status is pending, approved, denied, or expired.
- `read_secret` reads one secret path.
  Give an approved handle and the same path.
  The path must match the approved path for that handle.
  The path must be under an allowed prefix of the scope.
  It returns secret data only.
- `execute` runs one typed command for an approved handle.
  Give only the approved handle.
  The scope must map to one executor in `executors`.
  A `curl` scope uses the approved `url` claim.
  An `ssh` scope uses the approved `host`, `user`, and `command` claims.
  The URL or target must match an allowed authority.
  The master runs curl or ssh without a local shell.
  Redirects are blocked.
  One handle allows one execution.
  It returns bounded metadata and output.

Each agent has its own bearer credential.
The master maps the credential to one enrolled agent.
Identity never comes from tool arguments.
Each agent has its own allowed scopes.
Each agent has a concurrency cap.
A handle expires at the approval timeout plus 5 minutes for collection.
The master then closes the handle and frees its slot.
Each agent has a rate limit.
The default rate is 6 requests each minute.
That matches the plugin agent rate bucket.
One agent cannot use another agent handle.

## Risk

The master holds each enrollment token.
A master compromise can impersonate each agent.
Each token still needs human approval.
Keep enrollment tokens in a Kubernetes secret.
Mount the secret at `/run/secrets/proxyd-cmd` only.
Do not put a token in the config file.
Do not put a token in a Nix store path.
Use a network policy for agent pods only.
Use TLS or mTLS when the path needs it.
mTLS means both sides prove identity with certificates.

## Config

The config file holds no secret value.
It names secret files instead.
Credential hashes are hex SHA-256 values.
Hash one credential with `sha256sum` before use.

```json
{
  "listen": "0.0.0.0:8471",
  "metrics_listen": "127.0.0.1:9091",
  "default_tier": "local",
  "tiers": {
    "local": {
      "purpose": "Proxy-owned approval for low-risk actions",
      "approval": "local"
    },
    "remote": {
      "purpose": "External policy approval for secrets",
      "approval": "openbao",
      "credential": "openbao",
      "settings": {
        "openbao": {
          "bao_addr": "https://bao.mesh.example:8200",
          "mount": "auth/approval",
          "ca_cert_file": "/run/secrets/proxyd-cmd/ca.pem",
          "allow_http": false
        }
      }
    }
  },
  "approval": {
    "listen": "127.0.0.1:8472",
    "public_url": "https://proxyd-approval.example",
    "timeout_seconds": 300
  },
  "allow_plain_http": true,
  "executors": {
    "weather": {
      "kind": "curl",
      "allowed_hosts": ["wttr.in"],
      "timeout_seconds": 15,
      "max_stdout_bytes": 16384,
      "max_stderr_bytes": 4096
    }
  },
  "agents": [
    {
      "name": "bot-local",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/proxyd-cmd/bot-local.token",
      "approval_tier": "local",
      "allowed_scopes": ["weather"],
      "allowed_paths": {
        "weather": ["weather/current"]
      },
      "max_concurrent": 2,
      "rate_per_minute": 6
    },
    {
      "name": "bot-secret",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/proxyd-cmd/bot-secret.token",
      "approval_tier": "remote",
      "allowed_scopes": ["read"],
      "allowed_paths": {
        "read": ["secret/data/app"]
      },
      "max_concurrent": 2,
      "rate_per_minute": 6
    }
  ]
}
```

The `tiers` section defines named approval tiers.
The `local` and `remote` names are config labels.
Change tier names and `purpose` values to match the deployment.
Each tier pairs one approval provider with a strict credential provider.
A `local` approval tier must have no credential provider and no provider settings.
An `openbao` approval tier needs the `openbao` credential provider.
Each agent uses `approval_tier`.
An agent without `approval_tier` uses `default_tier`.
The default tier name is `local` when `default_tier` is empty.
The master selects the tier at startup.
The agent cannot select or change its tier.
An unknown tier or a bad provider pair fails startup.
The agent sees a generic failure when its tier fails.
The agent never sees the tier failure reason.
A remote tier failure never falls back to a local tier.
See [approval tiers](../docs/approval-tiers.md) for the full model and diagrams.

Optional fields set TLS for the listener.
Set `tls_cert_file` and `tls_key_file` together.
Set `client_ca_file` to require client certificates.
Plain HTTP needs a mesh-only listener.
Plain HTTP also needs a network policy.
Plain HTTP on a non-loopback address needs `allow_plain_http` true.
A partial TLS config fails at start.

An agent authenticates with either a bearer credential or a client certificate.
Set `client_cert_sha256` to the hex SHA-256 of the DER client certificate.
Certificate agents need `client_ca_file`, `tls_cert_file`, and `tls_key_file`.
Do not set `credential_sha256` or `credential_file` on a certificate agent.
Do not set `client_cert_sha256` on a bearer agent.
Duplicate certificate hashes fail startup.
The master compares the SHA-256 of the peer leaf certificate in constant time.
Bearer authentication stays available for bearer agents.

Each agent declares its allowed read paths.
`read_secret` refuses every path outside that list.
`auth`, `sys`, `identity`, and `cubbyhole` are always refused.
A scope with no entry refuses every read.
The master refuses a bad allowed path list at start.

## Local approval listener

Add an `approval` section when a tier uses the `local` approval provider.
The approval listener is shared by proxyd-hosted approval tiers.

```json
"approval": {
  "listen": "127.0.0.1:8472",
  "public_url": "https://proxyd-approval.example",
  "timeout_seconds": 300,
  "notification": {
    "primary": "ntfy",
    "fallback": "webhook",
    "ntfy": {
      "url": "https://ntfy.example",
      "topic": "proxyd-approvals",
      "token_file": "/run/secrets/proxyd-cmd/ntfy.token"
    },
    "webhook": {
      "url": "https://bridge.example/approval",
      "token_file": "/run/secrets/proxyd-cmd/webhook.token"
    }
  }
}
```

The approval listener is separate from the MCP and metrics listeners.
It serves `GET /approval/{id}?token=<view-token>` and `POST /approval/{id}/decision`.
The review page is read-only until the user submits approve or deny.
One decision is accepted for each request.
View and action tokens are random capability tokens.
The page shows the tier name and tier purpose.
The page shows verified request fields and escaped caller text.
The page escapes configured tier text.

The notifier has one primary and one optional different fallback.
Only the primary sends when it succeeds.
A failed primary logs the result and tries the fallback once.
If both fail, the approval request fails and removes the pending request.
Logs hold the tier, notifier name, role, outcome, and a short reason.
Logs never hold URLs, tokens, prompt text, or outputs.

`ntfy` and `webhook` URLs must use HTTPS, except on loopback.
Token files must have private permissions.
The default timeout is 300 seconds.

A local tier has no credential provider.
`read_secret` fails with a generic error on a local tier.
Proxyd stores no local secret file and no local secret value.
Use a remote tier with a credential provider for secret reads.

The approval listener has no TLS config yet.
Plain HTTP is acceptable for now.
TODO: Revisit TLS for the approval listener.
Pending approvals are in memory only.
A restart cancels pending approvals.
TODO: Evaluate key-value persistence for pending approvals.

The proxy-owned review page is shared by all tiers.
The remote OpenBao tier will use the same page after external notification mode lands.
Until then the OpenBao provider uses its own review page and notifications.

Stdio mode serves one named local agent.
Use `--stdio-agent bot-1` for a local MCP client.
Local process access is the gate in stdio mode.

The `executors` section maps one scope to one typed executor.
The executor kinds are `curl` and `ssh`.
Set `allowed_hosts` to the allowed authorities.
An authority is a host name or `host:port`.
For `curl`, the URL must be in the approved `url` claim.
HTTPS is the default.
The master refuses a missing authority, a wrong host, a wrong port, or a non-HTTPS URL.
Set `allow_http` true to accept plain HTTP for an allowed authority.
Plain HTTP is for private mesh services only.
The master adds HTTP to the curl protocol list only when `allow_http` is true.

```json
"prometheus": {
  "kind": "curl",
  "allowed_hosts": ["10.11.86.232:9090"],
  "allow_http": true,
  "timeout_seconds": 10
}
```

The curl executor blocks redirects and never uses a shell.

The `ssh` executor runs one remote command for an approved handle.
Set `allowed_hosts` to allowed `host` or `host:port` targets.
Set `allowed_users` to allowed SSH users.
Set `known_hosts_file` to an absolute trusted known-hosts file.
Set `credential_path` to the credential-provider path for the SSH key.
The request claims hold `host`, `user`, and `command`.
The host must match `allowed_hosts`.
The user must match `allowed_users`.
The command is passed as one argument to `ssh`.
The master uses fixed non-interactive options.
Host key checking is strict.
Password authentication, agent forwarding, port forwarding, and local commands are off.
The master resolves the private key from the bound tier credential provider.
The credential value holds `data.private_key`.
The master writes the key to a private temporary file and deletes it after the command.
The agent allowed paths must not cover `credential_path`.
The SSH executor reads stdout and stderr as streams of unknown size.
It keeps output up to `max_stdout_bytes` and `max_stderr_bytes`.
It drains excess output and sets `stdout_truncated` or `stderr_truncated`.

```json
"ssh": {
  "kind": "ssh",
  "allowed_hosts": ["10.26.15.3:2222"],
  "allowed_users": ["brentano"],
  "known_hosts_file": "/etc/proxyd-cmd/known_hosts",
  "credential_path": "secret/ssh/proxyd",
  "timeout_seconds": 30,
  "max_stdout_bytes": 16384,
  "max_stderr_bytes": 4096
}
```
The executor passes the image CA bundle to curl.
The timeout defaults to 15 seconds.
The stdout limit defaults to 16 KiB.
The stderr limit defaults to 4 KiB.
The `execute` result has `status`, `exit_code`, `stdout`, `stderr`, `duration_ms`, and `error`.
An approved handle allows one execution.
Request a new approval for each command.
The audit log records `execute` and `execute_refused` events.
It never records the URL, command text, or output.

The `tiers` section defines each approval tier.
Each tier pairs one approval provider with a strict credential provider.
The `local` approval provider is built into `proxyd-cmd`.
The `openbao` adapter is the built-in remote provider in the default build.
The master refuses startup when tiers are missing, unknown, or badly paired.
Each provider adapter validates its own settings.
The OpenBao adapter requires HTTPS, or loopback HTTP, unless `allow_http` is true.
Build without the `openbao` feature to remove the OpenBao dependency.
Tests inject in-process fake providers.

## k.ser.ink test stack notes

These notes are for the test stack only.
Set `approval.public_url` to `https://proxyd-approval.k.ser.ink`.
Add a separate approval Service and Ingress on port 8472.
Keep the approval listener off the public web.
Use a local tier for low-risk agents such as weather.
Use a remote OpenBao tier for secret reads.
Set `approval.notification.ntfy` to the NTFY server URL, topic, and priority.
Mount the NTFY token file from a Kubernetes Secret in the `proxyd` namespace.
Do not commit the token value.
The current stack uses the `proxyd-auditor` fake OpenBao provider for tests.
Wiring waits for the NTFY Secret and a proxyd release with the tier model.

## Metrics

The master serves Prometheus text format on `GET /metrics`.
The default metrics listener is `127.0.0.1:9091`.
Set `metrics_listen` in the config to change it.
The metrics listener is separate from the MCP listener.
The MCP listener returns `404` for `/metrics`.
Metrics hold fixed counters only.
They never hold a token, credential, reason, path, claim value, or handle.
Keep the metrics listener on a loopback or private network.
A cluster scrape can bind `0.0.0.0:9091` on the pod network only.
Add `prometheus.io/scrape`, `prometheus.io/port`, and `prometheus.io/path` to the pod.
Do not add the metrics port to a public Service or Ingress.

Metrics:

- `proxyd_cmd_build_info{version}` is one build gauge.
- `proxyd_cmd_mcp_requests_total{method,outcome}` counts MCP requests.
- `proxyd_cmd_mcp_tool_calls_total{tool,outcome}` counts MCP tool calls.
- `proxyd_cmd_auth_refused_total` counts refused bearer credentials.
- `proxyd_cmd_audit_events_total{event,status}` counts audit events.
- `proxyd_cmd_handles_expired_total` counts expired handles.

## Logs

`proxyd-cmd` writes each log line as one JSON object to stderr.
Each line has `time`, `level`, `service`, and `event` fields.
Audit events add `tier`, `agent`, `scope`, `handle`, and `status` fields.
Startup and fatal events add a `message` field.
`proxyd-auditor` writes each request record as one JSON object to stdout.
It writes startup and fatal messages to stderr.
A log collector can ship both streams to Loki.
Use `service` to tell the two services apart.

## Image

Build the OCI image from the flake.
OCI is the Open Container Initiative image format.

```fish
nix build .#proxyd-cmd-image
docker load < result
nix build .#proxyd-auditor-image
docker load < result
```

The `proxyd-auditor` image is a logging OpenBao test provider.
It is for test deployments only.

Push the images to your own registry.
Pin the image digest in the deployment.
Edit `deploy/k3s/proxyd-cmd.yaml` before use.
Create the config map and secret yourself.
The example sets pod fsGroup 65534 and secret mode 0440.
That mode lets uid 65534 read the token files.
This repository ships no secret value.

## Unverified

No live k3s cluster has run this master yet.
No real MCP client library has tested interop yet.
Integration tests start the binary over stdio and HTTP.
Tests use a fake OpenBao server.
Treat the first live run as an alpha test.

## Master and minion target

The master stays thin and long-lived.
It authenticates each agent and submits approval.
The current alpha executor runs in the master process.
The executor sits behind one interface in code.

The target core is provider-neutral.
The OpenBao plugin is one optional approval provider.
The target spawns one minion per command.
A minion is a short-lived Kubernetes Job.
The scoped token rides in a short-lived secret mount.
The Job has a hard deadline and resource limits.
A network policy limits it to its target only.
It returns the result through the master.
It dies with the token and its filesystem.

Minions are typed. Known types are `ssh`, `kubectl`,
`git`, `kv-read`, and `priv-command`.
Each scope maps to exactly one type in config.
The master selects from an allowlisted catalog.
Catalog images must pin a sha256 digest.
The agent cannot choose an image or a type.
Each type has its own network policy example.
Each type has its own deadline and limits.

```json
"minions": {
  "namespace": "agents",
  "catalog": {
    "kv-read": {
      "image": "registry.example.invalid/proxyd-minion-kv@sha256:REPLACE_ME",
      "deadline_seconds": 60,
      "cpu_limit": "100m",
      "memory_limit": "64Mi"
    }
  },
  "scope_types": { "read": "kv-read" }
}
```

Example manifests live in `deploy/k3s/minion`.
Master RBAC covers Jobs and secrets in one namespace.
RBAC is role-based access control in Kubernetes.
No live cluster has verified these manifests yet.
Minion Jobs are a hardening step before past-alpha.
