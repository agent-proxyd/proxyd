# proxyd-cmd deployment

For a single-host Docker Compose test stack, read [compose/README.md](compose/README.md).

`proxyd-cmd` is the approval-gated command proxy daemon.
The current alpha adapter speaks MCP.
MCP is the Model Context Protocol.
It is a separate process. It is not an OpenBao plugin.
Agents call tools over MCP.
The master requests human approval through an approval provider.
The OpenBao plugin is the first optional provider adapter.
The default alpha build includes the OpenBao adapter.
The config selects one approval provider and one credential provider.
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
  The approved `url` claim holds the command target.
  The scope must map to one executor in `executors`.
  The URL must use HTTPS and match an allowed host.
  The master runs curl without a shell.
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
  "providers": {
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
      "name": "bot-1",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/proxyd-cmd/bot-1.token",
      "allowed_scopes": ["read", "weather"],
      "allowed_paths": {
        "read": ["secret/data/app"],
        "weather": ["weather/current"]
      },
      "max_concurrent": 2,
      "rate_per_minute": 6
    }
  ]
}
```

Optional fields set TLS for the listener.
Set `tls_cert_file` and `tls_key_file` together.
Set `client_ca_file` to require client certificates.
Plain HTTP needs a mesh-only listener.
Plain HTTP also needs a network policy.
Plain HTTP on a non-loopback address needs `allow_plain_http` true.
A partial TLS config fails at start.

Each agent declares its allowed read paths.
`read_secret` refuses every path outside that list.
`auth`, `sys`, `identity`, and `cubbyhole` are always refused.
A scope with no entry refuses every read.
The master refuses a bad allowed path list at start.

## Local approval listener

Set `providers.approval` to `local` to use the proxyd-owned approval provider.
Add an `approval` section:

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
The page shows verified request fields and escaped caller text.

The notifier has one primary and one optional different fallback.
Only the primary sends when it succeeds.
A failed primary logs the result and tries the fallback once.
If both fail, the approval request fails.
Logs hold the notifier name, role, outcome, and a short reason.
Logs never hold URLs, tokens, prompt text, or outputs.

`ntfy` and `webhook` URLs must use HTTPS, except on loopback.
Token files must have private permissions.
The default timeout is 300 seconds.

Set `providers.credential` to `local` to use a file-backed local credential provider:

```json
"providers": {
  "approval": "local",
  "credential": "local",
  "settings": {
    "local": {
      "secret_files": {
        "secret/data/app": "/run/secrets/proxyd-cmd/app.json"
      }
    }
  }
}
```

Each secret file holds one JSON value for that approved path.
The config holds file paths only, not secret values.

Stdio mode serves one named local agent.
Use `--stdio-agent bot-1` for a local MCP client.
Local process access is the gate in stdio mode.

The `executors` section maps one scope to one typed executor.
The only executor kind is `curl`.
Set `allowed_hosts` to the allowed HTTPS host names.
The URL must be in the approved `url` claim.
The master refuses a missing host, a wrong host, or a non-HTTPS URL.
The executor blocks redirects and never uses a shell.
The executor passes the image CA bundle to curl.
The timeout defaults to 15 seconds.
The stdout limit defaults to 16 KiB.
The stderr limit defaults to 4 KiB.
The `execute` result has `status`, `exit_code`, `stdout`, `stderr`, `duration_ms`, and `error`.
An approved handle allows one execution.
Request a new approval for each command.
The audit log records `execute` and `execute_refused` events.
It never records the URL, command text, or output.

The `providers` section selects one approval provider and one credential provider.
The OpenBao adapter is the built-in provider in the default build.
The master refuses startup when either provider selection is missing or unknown.
Each provider adapter validates its own settings.
The OpenBao adapter requires HTTPS, or loopback HTTP, unless `allow_http` is true.
Build without the `openbao` feature to remove the OpenBao dependency.
Tests inject in-process fake providers.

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
Audit events add `agent`, `scope`, `handle`, and `status` fields.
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
