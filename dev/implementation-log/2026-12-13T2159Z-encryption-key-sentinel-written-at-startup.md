# Encryption key sentinel written at startup

> **Date:** 2026-12-13
> **Commits:** `664e66d4`..`85d890d6` on `claude/encryption-sentinel`

## What was built

| Feature | Files | Description |
|---|---|---|
| Sentinel value | `internal/crypto/sentinel.go` | `EncryptSentinel` / `DecryptSentinel`: a fixed value under AES-256-GCM with associated data `"encryption_sentinel"`, decrypted with the current key or the previous one |
| Store method | `internal/store/encryption_sentinel.go`, `queries/system_settings.sql` | `EnsureEncryptionSentinel` inserts the sentinel under the current key if absent (`ON CONFLICT DO NOTHING`), reads it back and returns `ErrEncryptionSentinelUndecryptable` when neither key decrypts it; never changes an existing sentinel |
| Startup refusal | `cmd/cvert-ops/encryption_sentinel.go`, `main.go` | `serve` (after auto-migrate) and `worker` call it and refuse to start on any error; the message names both key variables and the rotation runbook |
| Rotation | `cmd/cvert-ops/rotate.go` | `rotate-encryption-key` reads the sentinel row `FOR NO KEY UPDATE` with the other rows and re-encrypts it in the same transaction; an undecryptable sentinel fails the run and names the row |
| Doctor | `internal/doctor/checks.go` | Uses the shared helper and key constant; the "not initialized" warning now says to start `serve` or `worker` |

## Key implementation decisions

- **Refusal on a wrong key** — Sam's decision (2026-12-13). A database error while writing or reading the sentinel also stops startup.
- **Startup never re-encrypts the sentinel** — only the rotation command does, so a process started with the new key and the old one as previous leaves it under the old key until `rotate-encryption-key` runs; step 5 of the runbook then removes the previous key safely.
- **Recovery from a lost key or a damaged sentinel** — delete the row as the migration role; the next start writes a new one. Documented in the runbook and the command help.
- **Metrics registration after the check** — `prometheus.MustRegister` of the pool collector moved after the sentinel check in both commands, so a refused start registers nothing and the command-level test can run `serve` and `worker` in one process.
- **What the check proves** — a sentinel that decrypts shows only that a configured key is the one the stored sentinel is encrypted under (the first start's key, or the last rotation's); it reads no other encrypted value. An installation whose key was already wrong when the sentinel was first written is not detected. `rotate-encryption-key` (same key as current and previous) is the complete check, and it handles the sentinel last, so a decryption error on the `system_settings` row means every other value decrypted.
- **Refusal text names both causes** — a wrong key or a damaged sentinel, since a truncated value fails the same way.
- **Compose gives the app role DELETE** — `docker/init-app-role.sh` sets default privileges `SELECT, INSERT, UPDATE, DELETE`, while migration-only installs have only migration 000035's `SELECT, INSERT, UPDATE` on `system_settings`; the runbook tells operators to delete the sentinel as the migration role without claiming either.

## Gotchas discovered

- **Docker Desktop engine 500** — hit twice during this work (about 03:30 and 04:15 local); the second time no test processes were running, and `docker desktop restart` fixed it.

## Quality checks

- **go build ./...:** clean
- **golangci-lint** (`./cmd/... ./internal/crypto/... ./internal/store/... ./internal/doctor/...`): 0 issues
- **Tests:** see the PR description
