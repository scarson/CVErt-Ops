# Rotation takes no-key-update locks and gives recovery guidance per secret

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §5 (`rotate-encryption-key` and TOTP secrets); code-quality review of the SSO update fix, the rotation commit and the SSO PATCH lock test

## What was built

| Change | File | Description |
|---|---|---|
| Lock mode | `cmd/cvert-ops/rotate.go` | The three reads lock with `ORDER BY id FOR NO KEY UPDATE` instead of `FOR UPDATE`. `FOR UPDATE` conflicts with the `FOR KEY SHARE` lock every foreign-key check takes, so inserts of deliveries, rule and report bindings for a locked channel (and SSO email domains for a locked connection) waited for the whole run, with a deadlock possible. The UPDATE changes no key column, so `FOR NO KEY UPDATE` is the lock it takes anyway; other writers of the row still wait. |
| Zero current key | `cmd/cvert-ops/rotate.go` | `reEncryptAllEncryptedColumns` refuses an all-zero current key, as it already refused an all-zero previous key. Before this, a zero current key re-encrypted every value under the all-zero key. |
| Counts by table | `cmd/cvert-ops/rotate.go` | Each `encryptedTable` has a `count` function returning its field of `reEncryptedCounts`, so reordering the tables cannot assign a count to the wrong table. |
| Help text | `cmd/cvert-ops/rotate.go` | Short description says "encrypted values". The long text names the lock mode and that inserts referencing a locked row do not wait, and gives one recovery step per undecryptable case: webhook secondary (clear-secondary), webhook primary (rotate-secret, then clear-secondary), soft-deleted channel (set the column to NULL), SSO client secret (PATCH with `client_secret`), TOTP secret (the user removes TOTP and enrolls again, or an org admin resets their MFA). |
| Test layout | `internal/api/sso_test.go` | `TestPatchSSO_ClientSecret`'s doc comment is back above its own function. |

## Tests

- `TestRotateEncryptionKey_ForeignKeyInsertDoesNotWait`: with the `afterReads` hook holding the rotation's locks, `BindChannelToRule` for a locked channel completes within a 3-second timeout. It failed first with `context deadline exceeded`. The hook is released in `t.Cleanup` so a failure cannot hang the database cleanup.
- `TestRotateEncryptionKey_RefusesWithoutCurrentKey`: a zero current key gives an error naming the current key and changes nothing. It failed first with a nil error.
- `TestRotateEncryptionKey_ConcurrentSigningSecretRotationWaits` still passes: `RotateSigningSecret`'s UPDATE still waits for the row lock.

## Quality checks

- `go test ./cmd/cvert-ops/ -run TestRotate -count=1`: all pass.
- `go test ./internal/api/ -run SSO -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./cmd/cvert-ops/... ./internal/api/...`: 0 issues.
