# Proxyd auditor

`proxyd-auditor` is a logging OpenBao test provider.
It uses `proxyd-core` for handle status and request validation.
It is a test service only.
Do not use it as a real policy source.

## Service

The default listener is `0.0.0.0:8080`.
The default metrics listener is `127.0.0.1:9091`.
Set `--metrics-listen` to change the metrics listener.
Set `--agent-token-file` to require one configured enrollment token.
When set, a login with a wrong or empty `agent_token` fails.
The token hash is compared in constant time.
Logs never hold the token value.
The Nix package is `.#proxyd-auditor`.
The OCI image package is `.#proxyd-auditor-image`.

## Endpoints

- `GET /healthz` returns `ok`.
- `GET /requests` returns the bounded request log.
- `GET /metrics` returns Prometheus text format on the metrics listener.
- `GET /ssh-public-key` returns the ephemeral test SSH public key.
- `POST /v1/auth/approval/login` accepts one OpenBao approval login body.
- `POST /v1/auth/approval/poll` returns an approved grant for a valid poll token.
- `GET /v1/secret/{*path}` returns one demo secret value for an issued grant.
- `GET /v1/secret/ssh/proxyd` returns the ephemeral test SSH private key for an issued grant.
The main listener returns `404` for `/metrics`.

## Metrics

`proxyd_auditor_build_info{version}` is one build gauge.
`proxyd_auditor_requests_total{request,outcome}` counts provider requests.
`request` is `login`, `poll`, or `secret`.
`outcome` is `ok`, `bad_json`, `invalid_request`, `forbidden`, or `bad_request`.
The metrics hold no token, path, reason, request id, poll token, or grant.
Keep the metrics listener on a loopback or private network.
A cluster scrape can bind `0.0.0.0:9091` on the pod network only.
Add `prometheus.io/scrape`, `prometheus.io/port`, and `prometheus.io/path` to the pod.
Do not add the metrics port to a public Service or Ingress.

## Logging

Each request adds one sanitized JSON record.
The service keeps the last 256 records for `GET /requests`.
With stdout logging enabled, each record is also printed as one JSON line.

Each record has `time`, `level`, `service`, and `event` fields.
`service` is `proxyd-auditor`.
Startup and fatal messages are JSON lines on stderr.
They also have `time`, `level`, `service`, `event`, and `message` fields.
The log collector can ship both streams to Loki.
Loki queries can filter on `namespace`, `container`, and `service_name`.

The records hold request kind, method, agent name, scope, and validation flags.
They hold claim keys, not claim values.
They hold the reason byte count, not the reason text.
They never hold an agent token, poll token, grant, or secret value.

The test-only OpenBao path is `secret/data/app`.
The demo secret value is `proxyd-auditor`.
The test SSH key is generated in the pod at first use.
The public key is on `/ssh-public-key`.
The private key goes only to the grant-authenticated credential path.
The test key is not written to the request log.

## Limits

The request body limit is 64 KiB.
The request log holds 256 records.
The poll token is one time per request grant.
A bad poll token returns `403`.
A bad secret grant returns `403`.
