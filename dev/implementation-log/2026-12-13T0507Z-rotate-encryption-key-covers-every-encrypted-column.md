# rotate-encryption-key covers every encrypted column

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §5 (`rotate-encryption-key` and TOTP secrets): re-encrypt TOTP and webhook secrets as well as SSO client secrets, with row locks against concurrent writers

## What was built

| Change | File | Description |
|---|---|---|
| Rotation | `cmd/cvert-ops/rotate.go` | `rotateEncryptionKeys` becomes `reEncryptAllEncryptedColumns`. In one transaction it reads `sso_connections.client_secret_enc` (associated data: org ID), `mfa_credentials.secret_enc` where not null (TOTP; user ID, as `internal/api/auth_mfa.go` encrypts it) and `notification_channels.signing_secret_enc` / `signing_secret_secondary_enc` where either is not null (`notify.SigningSecretAAD`), each with `SELECT ... ORDER BY id FOR UPDATE`, then updates each row requiring one affected row. It returns `reEncryptedCounts` (rows per table), which the command prints. |
| Test hook | `cmd/cvert-ops/rotate.go` | An `afterReads func()` parameter, nil in production, runs after the reads with the row locks held. |
| Errors | `cmd/cvert-ops/rotate.go` | A value that decrypts with neither key fails and rolls back the run: `<table> row <id>: decrypt <column>: <crypto error>`. For webhooks the column names the slot. |
| Help text | `cmd/cvert-ops/rotate.go` | Lists the four columns, the clear-secondary recovery for a webhook secondary, and the four-step procedure from the design (restart, or recreate under Compose; run; wait five minutes for TOTP enrollment tokens; remove the previous key and restart). Says a config reload is not used for a key change. |
| Shared helper | `internal/testutil/lock_wait.go`, `internal/store/admin_delivery_test.go` | `waitForLockWait` moved from the store tests to `(*TestDB).WaitForLockWait` so the rotation tests use the same `pg_stat_activity` poll. |
| Comment | `internal/notify/worker.go` | The recorded error for an undecryptable secret says the configured keys cannot decrypt it; the comment no longer says it "names the key problem". |

## Key implementation decisions

- Soft-deleted webhook channels are included. Their secrets are under the old key too, and a receiving system may still accept a deleted channel's secret, so leaving it under a retired key keeps it exposed to that key. The cost: an undecryptable secret on a deleted channel fails the run, and clear-secondary does not reach deleted channels, so recovery needs SQL (set the column to NULL).
- Locks are taken in table order and `ORDER BY id`, so two runs lock rows in the same order.
- Counts are rows, not values: a webhook channel with both secrets counts once.
- The encryption sentinel in `system_settings` (`internal/doctor/checks.go`) is only read; nothing in the code writes it, so there is nothing to rotate there.

## Tests

`cmd/cvert-ops/rotate_test.go` (the command runs as `cvert_ops_app`, which RLS restricts):

- `TestRotateEncryptionKey_ReEncryptsEveryEncryptedColumn`: SSO connection, TOTP and email-OTP credentials, a webhook channel with both secrets, a soft-deleted webhook channel and an email channel. Every value decrypts with the new key alone to its plaintext; the email-OTP row and the email channel stay NULL; counts are 1/1/2.
- `TestRotateEncryptionKey_UndecryptableValueRollsBackEverything`: four subtests, one corrupted value each (SSO, TOTP, webhook primary, webhook secondary). The error names table, row ID and column; every value is byte-identical to before the run.
- `TestRotateEncryptionKey_ConcurrentSigningSecretRotationWaits`: the hook holds the transaction; `store.RotateSigningSecret` is seen waiting on a lock in `pg_stat_activity`; after release the primary is the concurrent ciphertext and the secondary the re-encrypted former primary. Break-tested: without `FOR UPDATE` on the channel read it fails ("no RotateSigningSecret statement waited for a lock within 10s").
- `TestRotateEncryptionKey_SSOMetadataEditReadBeforeRotationKeepsNewCiphertext`: read, rotate, metadata-only update with a nil secret; the new-key ciphertext and the metadata change are both present.
- `internal/config/reload_test.go`: `TestReloadConfig_KeepsLoadedPreviousEncryptionKey` pins that a reload whose file omits or empties `SSO_ENCRYPTION_KEY_PREVIOUS` keeps the loaded previous key (procedure step 4).

## Gotchas

- The first version of the concurrency test hung when it failed: `t.Fatalf` left the rotation goroutine blocked in the hook with its transaction open, and the database cleanup waited for it. The test now releases the hook in `t.Cleanup` through a `sync.OnceFunc`.

## Quality checks

- `go test ./cmd/cvert-ops/... ./internal/store/... ./internal/api/... ./internal/config/... ./internal/testutil/... -count=1 -timeout=600s`: all five packages pass (cmd/cvert-ops 14 s, store 76 s, api 124 s, config 1 s, testutil 50 s).
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...`: clean.
