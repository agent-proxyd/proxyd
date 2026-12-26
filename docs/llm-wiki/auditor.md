# Proxyd auditor

`proxyd-auditor` is a logging OpenBao test provider.
It uses `proxyd-core` for handle status and request validation.
It is a test service only.
Do not use it as a real policy source.

## Service

The default listener is `0.0.0.0:8080`.
The Nix package is `.#proxyd-auditor`.
The OCI image package is `.#proxyd-auditor-image`.

## Endpoints

- `GET /healthz` returns `ok`.
- `GET /requests` returns the bounded request log.
- `POST /v1/auth/approval/login` accepts one OpenBao approval login body.
- `POST /v1/auth/approval/poll` returns an approved grant for a valid poll token.
- `GET /v1/secret/{*path}` returns one demo secret value for an issued grant.

## Logging

Each request adds one sanitized JSON record.
The service keeps the last 256 records for `GET /requests`.
With stdout logging enabled, each record is also printed as one JSON line.

The records hold request kind, method, agent name, scope, and validation flags.
They hold claim keys, not claim values.
They hold the reason byte count, not the reason text.
They never hold an agent token, poll token, grant, or secret value.

The test-only OpenBao path is `secret/data/app`.
The demo secret value is `proxyd-auditor`.

## Limits

The request body limit is 64 KiB.
The request log holds 256 records.
The poll token is one time per request grant.
A bad poll token returns `403`.
A bad secret grant returns `403`.
