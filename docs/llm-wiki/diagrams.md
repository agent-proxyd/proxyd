# Architecture and data flow diagrams

This page holds the Mermaid JS diagrams for `proxyd`.
The master and minion views include planned parts. They are marked as planned.

## Current MCP adapter flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant M as proxyd-cmd master
  participant P as OpenBao approval plugin
  participant O as OpenBao secret path

  A->>M: request_approval(scope, path, reason)
  M->>P: login(agent_id, agent_token, scope, claims, async)
  P-->>M: request_id and poll_token
  loop Until decision
    A->>M: poll_approval(handle)
    M->>P: poll(request_id, poll_token)
    P-->>M: status and approved token
  end
  A->>M: read_secret(handle, path)
  M->>O: read approved path with token
  O-->>M: secret data
  M-->>A: secret data only
```

## Agent-scoped approval tiers

```mermaid
flowchart LR
  A1[Agent bot-local] -->|approval_tier local| T1[local tier]
  A2[Agent bot-secret] -->|approval_tier remote| T2[remote tier]
  T1 --> P1[local approval provider]
  T1 --> C1[no credential provider]
  T2 --> P2[openbao approval provider]
  T2 --> C2[openbao credential provider]
  A1 --> M[proxyd-cmd master]
  A2 --> M
  M -->|bound tier| T1
  M -->|bound tier| T2
```

## Local tier review flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant M as proxyd-cmd master
  participant S as In-memory approval store
  participant N as Notifier chain
  participant H as Human approver
  participant T as Target HTTPS host
  A->>M: request_approval(scope, path, reason, claims)
  M->>S: Create pending record with capability tokens
  M->>N: Send tier, purpose, review URL, and actions
  N-->>H: NTFY or webhook prompt
  H->>M: GET /approval/{id}?token={view_token}
  S-->>H: Escaped review page with tier and purpose
  H->>M: POST /approval/{id}/decision
  M->>S: Record one decision
  A->>M: poll_approval(handle)
  M->>S: Poll with poll_token
  S-->>M: status and approved grant
  A->>M: execute(handle)
  M->>T: One typed curl request
  T-->>M: Bounded output
  M-->>A: Bounded result without credentials
```

The local tier has no credential provider.
`read_secret` fails on a local tier.
See [approval-tiers.md](../approval-tiers.md) for the full local tier notes.

## Planned proxyd-cmd and one-shot minion flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant C as Client adapter
  participant D as proxyd-cmd master
  participant P as Approval provider
  participant Q as Master task queue
  participant K as Kubernetes Job API
  participant M as proxyd-minion
  participant T as Target or OpenBao
  participant L as Audit log

  A->>C: execute(scope, typed operation, args)
  C->>D: submit request
  D->>L: log request metadata only
  D->>P: request approval
  P-->>D: decision and approved token in master only
  alt Approved
    D->>L: log decision and credential issue metadata
    D->>Q: enqueue one bounded task
    Q->>K: create one Job, one short-lived secret, one deadline
    K->>M: start one minion pod
    M->>M: read one task and one short-lived credential
    M->>T: run one command
    T-->>M: output and exit code
    M-->>D: bounded result through result channel
    D->>L: log command metadata, exit code, output policy
    D->>K: delete secret and Job after result or deadline
    D-->>C: bounded result only, never the token
    C-->>A: result
  else Denied or expired
    P-->>D: denial or expiry
    D->>L: log decision
    D-->>C: failure
    C-->>A: failure
  end
```

## Diagram notes

- The current executor runs inside the master process.
- The minion Job manifest is a template only in the current tree.
- The OpenBao plugin is one optional remote approval and policy provider.
- The master selects one named tier for each agent.
- Each tier pairs one approval provider with a strict credential provider.
- The local tier has no credential provider and cannot resolve secrets.
- The master holds approved tokens and target credentials.
- The minion gets one task and one short-lived credential.
- Output logging follows the scope policy. The default is metadata only.
