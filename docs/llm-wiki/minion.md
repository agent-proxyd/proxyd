# Minion runtime

`proxyd-minion` is one-shot. It reads one task file, runs one command, writes one result JSON, and exits.

## Task file

Default path: `/run/secrets/minion/task.json`.

The task is JSON with these fields:

| Field | Rule |
| --- | --- |
| `version` | Must be `1`. |
| `request_id`, `agent`, `scope`, `kind` | Valid label-style identifiers, 1 to 63 bytes. |
| `argv` | 1 to 128 strings. `argv[0]` is nonempty. Each entry is at most 4096 bytes. Total argv is at most 32 KiB. No NUL bytes. |
| `cwd` | Optional safe absolute path, at most 1024 bytes. No `..` components. |
| `stdin` | Optional text, at most 64 KiB. |
| `env` | At most 32 entries. Keys match `[A-Za-z_][A-Za-z0-9_]*`. Values are at most 4096 bytes. No NUL bytes. |
| `timeout_seconds` | 1 to 600. |
| `max_stdout_bytes`, `max_stderr_bytes` | 1 to 1048576. |

Unknown fields are refused.
The task holds no credential value.
A task file over 64 KiB is refused.

## Execution

The runtime runs `argv` directly.
It adds no shell.
It clears the inherited environment.
It sets a default `PATH` if the task env has no `PATH`.
It sets a new process group.
It pipes stdout and stderr into bounded readers.
The readers keep draining after the limit, but do not store more bytes.
On timeout, the runtime kills the process group and waits briefly.
The result is bounded text and metadata only.

## Result JSON

The minion writes one JSON object to stdout.

| Field | Meaning |
| --- | --- |
| `version` | Result version, `1`. |
| `request_id` | Task request id. |
| `status` | `success`, `failed`, `timed_out`, or `rejected`. |
| `exit_code` | Exit code when the command completed. |
| `stdout`, `stderr` | Bounded text, decoded with UTF-8 lossy rules. |
| `stdout_truncated`, `stderr_truncated` | Whether the stream hit its limit. |
| `duration_ms` | Wall-clock duration. |
| `error` | Short failure reason, if any. |

The minion exits zero when it writes a valid result JSON.
The result carries the command outcome.

## Current limits

- The master does not create Jobs or deliver task files yet.
- The minion does not read or broker credentials itself.
- Skill-specific images must provide the allowed command tools.
- Output logging and retention policy are not built yet.
