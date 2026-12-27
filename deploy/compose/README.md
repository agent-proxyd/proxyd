# proxyd compose stack

This directory holds a single-host Docker Compose test stack for `proxyd-cmd`
and `proxyd-auditor`.

The stack is for tests only.
`proxyd-auditor` has no authentication and issues fake grants.
Keep all published ports on loopback.
Never put this stack on the open web.

## Files

- `compose.yaml` defines `proxyd-cmd` and `proxyd-auditor`.
- `config/proxyd-cmd-config.json` defines a `remote` approval tier that points `proxyd-cmd` at `http://proxyd-auditor:8080`.
- `config/bot-compose.token` is a fake test enrollment token.
- `smoke.sh` runs the `request_approval`, `poll_approval`, and `read_secret` flow.

The committed test credential is `proxyd-compose-test-token`.
It is a fake value for this test stack only.
The fake enrollment token is not a real secret.
The test config also has a `weather` scope for one approved curl call to `wttr.in`.
The test agent uses the `remote` tier because the fake auditor supplies a test secret.
The local tier needs no OpenBao provider and has no credential provider.

## Build and load images

The Compose file uses the Nix-built OCI images.
Build and load each image into the local Docker daemon:

```fish
nix build .#proxyd-cmd-image
docker load < result
nix build .#proxyd-auditor-image
docker load < result
```

The images are tagged `proxyd-cmd:0.0.1-alpha.0` and
`proxyd-auditor:0.0.1-alpha.0`.
Set `PROXYD_TAG` to use another tag.

## Prepare files

`proxyd-cmd` checks file owner and mode.
The container uses your host UID and GID.
Restrict the test token file and keep the config directory private:

```fish
chmod 700 deploy/compose/config
chmod 600 deploy/compose/config/bot-compose.token
set -lx PROXYD_UID (id -u)
set -lx PROXYD_GID (id -g)
```

If your host UID or GID is not 1000, export both variables before Compose.
The config and token mounts are read-only.

## Start

```fish
docker compose -f deploy/compose/compose.yaml up -d
docker compose -f deploy/compose/compose.yaml ps
```

The stack publishes these loopback ports:

- `127.0.0.1:8471`: MCP endpoint (`POST /mcp`) and `/healthz`.
- `127.0.0.1:8080`: auditor `/requests` and `/healthz`.
- `127.0.0.1:9091`: `proxyd-cmd` metrics (`GET /metrics`).
- `127.0.0.1:9092`: `proxyd-auditor` metrics (`GET /metrics`).

Set `PROXYD_CMD_PORT`, `PROXYD_AUDITOR_PORT`,
`PROXYD_CMD_METRICS_PORT`, or `PROXYD_AUDITOR_METRICS_PORT` to change a host
port.

## MCP request

The MCP listener needs the test bearer credential.
This example checks health and sends one MCP `initialize` request:

```fish
set TOKEN proxyd-compose-test-token
curl -fsS http://127.0.0.1:8471/healthz
curl -fsS -H "Authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' \
  http://127.0.0.1:8471/mcp
```

Run the full smoke flow:

```fish
sh deploy/compose/smoke.sh
```

The script sends `request_approval`, `poll_approval`, and `read_secret`.
It checks the captured requests and the metrics counters.
It prints the sanitized request records from `proxyd-auditor`.

Inspect the captured requests and logs directly:

```fish
curl -fsS http://127.0.0.1:8080/requests | jq -c '.requests[]'
docker compose -f deploy/compose/compose.yaml logs proxyd-auditor
```

Inspect metrics directly:

```fish
curl -fsS http://127.0.0.1:9091/metrics
curl -fsS http://127.0.0.1:9092/metrics
```

The service logs are JSON lines.
`proxyd-cmd` writes to stderr.
`proxyd-auditor` writes request records to stdout.

## Stop

```fish
docker compose -f deploy/compose/compose.yaml down --remove-orphans
```

## Limits

This stack is a test provider setup without Kubernetes.
The current alpha stack covers approval and secret lookup only.
Command execution still targets Kubernetes Jobs.
A standalone host executor is a separate future adapter.
Do not use the fake token or the test provider outside this test stack.
