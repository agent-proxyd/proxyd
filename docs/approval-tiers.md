# Approval tiers

An approval tier is a named approval boundary.
A tier pairs one approval provider with a strict credential provider.
The master selects one tier for each agent.
The agent cannot select or change its tier.
The tier name and purpose are visible on the review page.

## Tier model

The config holds named tiers in `tiers`.
The default example names are `local` and `remote`.
Tier names are config labels.
The `purpose` value is an operator description.
Both the name and purpose are bounded config values.

Each agent has an optional `approval_tier`.
An agent without `approval_tier` uses `default_tier`.
The master refuses startup when a tier name or purpose is invalid.
The master refuses startup when an agent or default names an unknown tier.

The tier provider pairing is strict:

| Tier example | Approval provider | Credential provider | Purpose |
| --- | --- | --- | --- |
| `local` | `local` | none | Proxyd owns approval state and secrets are not available |
| `remote` | `openbao` | `openbao` | An external provider owns policy and credential grants |

A `local` approval tier must have no credential provider and no provider settings.
An `openbao` approval tier must use the `openbao` credential provider.
The master refuses startup when a tier has an unknown provider or a bad pair.

A failed remote request never falls back to a local tier.
Tier choice is policy, not availability.
Notifier fallback is different.
It only changes how one tier delivers its prompt.

## Agent tier selection

```mermaid
flowchart LR
  A1[Agent bot-local] -->|approval_tier: local| T1[local tier]
  A2[Agent bot-secret] -->|approval_tier: remote| T2[remote tier]
  A3[Agent without approval_tier] -->|default_tier| D[Default tier]
  D --> T1
  T1 --> P1[local approval provider]
  T1 --> C1[no credential provider]
  T2 --> P2[openbao approval provider]
  T2 --> C2[openbao credential provider]
```

The master stores the selected tier on the agent runtime at startup.
Tool arguments cannot change the tier.
All approval, poll, and credential requests use the same bound tier.

## Local tier

The local tier is a proxyd-owned approval path for operations that do not need a credential provider.
A local tier has these parts:

- The local approval provider stores pending requests in memory.
- The shared approval listener serves the review page and decision route.
- The notifier chain sends the review link and actions.
- The master handle store keeps the approved handle and grant.
- The typed executor runs the approved command.
- No credential provider exists for this tier.

The local tier does not store secrets.
Proxyd has no local secret file provider.
`read_secret` returns the generic failure `read secret failed` on a local tier.
An approval for a secret path does not make a local secret available.
Use a remote tier with a credential provider for secret reads.

### Local tier components

```mermaid
flowchart LR
  Agent[Agent] -->|MCP request with bearer token| MCP[MCP listener]
  subgraph Master[proxyd-cmd master]
    MCP --> Auth[Agent auth and bound tier]
    Auth --> Local[Local approval provider]
    Auth --> Handles[Master handle store]
    Local --> State[In-memory pending approval store]
    Local --> Notify[Notifier chain]
    State --> Review[Shared review page]
    Review -->|approve or deny| State
    Handles -->|poll token| Local
    Handles -->|approved handle| Exec[Typed executor]
  end
  Notify -->|primary then fallback| Delivery[NTFY or webhook]
  Delivery --> Human[Human approver]
  Human -->|review URL and actions| Review
  Exec -->|approved URL claim| Target[Target HTTPS host]
```

The approval listener is separate from the MCP listener and the metrics listener.
The notifier chain is shared by proxyd-hosted approval tiers.
The local tier has no credential provider.

### Local tier request flow

1. The agent sends `request_approval` with a scope, path, reason, and claims.
2. The master checks the agent, scope, path, claims, rate, and concurrency.
3. The local provider makes a pending record in memory.
4. The record holds a poll token, a view token, and an action token.
5. The notifier chain sends the tier name, purpose, review URL, and actions.
6. The primary notifier sends first.
   A failed primary tries the fallback once.
7. The human opens the review page and sends approve or deny.
8. The decision route checks the action token and records one decision.
9. The agent polls the handle with `poll_approval`.
10. The master polls the local provider with the poll token.
11. An approved handle returns a grant to the master handle store.
12. The agent calls `execute` for one typed command.
13. `read_secret` fails because a local tier has no credential provider.

```mermaid
sequenceDiagram
  participant A as Agent
  participant M as proxyd-cmd master
  participant S as In-memory approval store
  participant N as Notifier chain
  participant H as Human approver
  participant T as Target HTTPS host
  A->>M: request_approval(scope, path, reason, claims)
  M->>M: Check agent, scope, path, rate, and concurrency
  M->>S: Create pending record with poll, view, and action tokens
  M->>N: Send tier, purpose, review URL, and actions
  N-->>H: NTFY or webhook prompt
  H->>M: GET /approval/{id}?token={view_token}
  M->>S: Check view token and expiry
  S-->>H: Review page with escaped tier, purpose, and caller text
  H->>M: POST /approval/{id}/decision with action token
  M->>S: Record approve or deny once
  A->>M: poll_approval(handle)
  M->>S: Poll request_id with poll_token
  S-->>M: pending, approved, denied, or expired
  A->>M: execute(handle)
  M->>T: One typed curl request from the approved URL claim
  T-->>M: Bounded output
  M-->>A: Bounded result without credentials
```

### Local approval state

```mermaid
stateDiagram-v2
  [*] --> Pending: request_approval
  Pending --> Approved: approve with action token
  Pending --> Denied: deny with action token
  Pending --> Expired: timeout
  Approved --> [*]: poll returns the approved grant
  Denied --> [*]
  Expired --> [*]
  note right of Pending: GET never changes state. One decision only.
  note right of Approved: One execute per handle. No secret read on the local tier.
```

`GET /approval/{id}?token=<view-token>` is read-only.
`POST /approval/{id}/decision` needs the separate action token.
The page escapes all caller text and configured tier text.
The response sets no-store, no-referrer, and a restrictive CSP header.
Approval tokens expire with the request.
A request accepts one decision.
Terminal states are approved, denied, and expired.

Pending records live in memory only.
A restart cancels pending approvals.
This is acceptable for the alpha.
Key-value persistence can come later.

### Local tier failures

The master returns a generic error to the agent.
The agent sees `approval login failed` or `approval poll failed`.
The agent never sees the provider failure reason, URL, or token.
If all configured notifiers fail, the request fails.
The pending request is removed in that case.

The notifier chain has one primary and one optional different fallback.
Only the primary sends when it succeeds.
A failed primary logs the result and tries the fallback once.
Logs hold the tier, notifier, role, outcome, and a short reason.
Logs never hold URLs, tokens, prompt text, or outputs.

## Shared review page and remote tier

The proxy-owned review page is shared by all tiers.
The review page shows the tier name and tier purpose.
The local tier records decisions directly.
The remote tier will forward decisions to its external provider.
That remote path needs the OpenBao external-notification mode.
The OpenBao plugin still uses its own review page until that mode lands.

A remote tier uses an external approval and policy provider.
The OpenBao adapter is the first remote provider.
A remote tier pairs `openbao` approval with `openbao` credentials.
A remote provider failure fails the request.
It never becomes a local approval request.

## Configuration example

```json
{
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
    "public_url": "https://proxyd-approval.k.ser.ink",
    "timeout_seconds": 300,
    "notification": {
      "primary": "ntfy",
      "fallback": "webhook",
      "ntfy": {
        "url": "https://ntfy.example",
        "topic": "proxyd-approvals",
        "token_file": "/run/secrets/proxyd-cmd/ntfy.token",
        "priority": 4
      },
      "webhook": {
        "url": "https://bridge.example/approval",
        "token_file": "/run/secrets/proxyd-cmd/webhook.token"
      }
    }
  },
  "executors": {
    "weather": {
      "kind": "curl",
      "allowed_hosts": ["wttr.in"]
    }
  },
  "agents": [
    {
      "name": "bot-local",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/proxyd-cmd/bot-local.token",
      "approval_tier": "local",
      "allowed_scopes": ["weather"],
      "allowed_paths": {"weather": ["weather/current"]}
    },
    {
      "name": "bot-secret",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/proxyd-cmd/bot-secret.token",
      "approval_tier": "remote",
      "allowed_scopes": ["read"],
      "allowed_paths": {"read": ["secret/data/app"]}
    }
  ]
}
```

The approval host name is a config value.
For the k.ser.ink test stack, use `proxyd-approval.k.ser.ink`.
The NTFY URL, topic, priority, and token file are config values.
Provide the NTFY token with a Kubernetes Secret in the `proxyd` namespace.
Do not commit the token value.

## Planned local tier deployment

This diagram shows the planned deployment shape for the k.ser.ink test stack.
It is not wired yet.

```mermaid
flowchart TB
  subgraph K3s[k3s cluster]
    subgraph ProxydNS[namespace proxyd]
      Cmd[proxyd-cmd pod]
      MCPSvc[MCP Service port 8471]
      ApprovalSvc[Approval Service port 8472]
      ApprovalIngress[Approval Ingress proxyd-approval.k.ser.ink]
      Cmd --- MCPSvc
      Cmd --- ApprovalSvc
      ApprovalSvc --- ApprovalIngress
      Prom[monitoring Prometheus scrape port 9091]
      Prom -.-> Cmd
    end
    Ntfy[NTFY server]
  end
  AgentPod[Agent pod] -->|MCP| MCPSvc
  Human[Human approver] -->|review page| ApprovalIngress
  Cmd -->|notifier request| Ntfy
  Ntfy -->|prompt with review link| Human
```

## Current limits and follow-ups

- The approval listener has no TLS config yet.
  Plain HTTP is acceptable for now with `allow_plain_http` on a non-loopback bind.
  TODO: Revisit approval listener TLS.
- Pending approvals live in memory only.
  TODO: Evaluate key-value persistence for pending approvals.
- The notifier chain validates HTTPS, or loopback HTTP, for NTFY and webhook URLs.
  Decide whether private-mesh HTTP is acceptable for the internal NTFY server.
- The OpenBao external-notification mode is still a follow-up.
- The all-notifiers-failed behavior is open for review.
  The current behavior fails the request and removes the pending request.
- The k.ser.ink test stack still needs the approval Service, Ingress, NTFY Secret, and tier config.
