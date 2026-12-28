# SSO update keeps the stored client secret

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §5 (`rotate-encryption-key` and TOTP secrets), "Concurrent edits": the SSO connection update must not write back a ciphertext it read before a key rotation

## What was built

| Change | File | Description |
|---|---|---|
| Nullable secret | `internal/store/queries/sso.sql`, `internal/store/generated/sso.sql.go` | `UpdateSSOConnection` sets `client_secret_enc = COALESCE(sqlc.narg('client_secret_enc'), client_secret_enc)`. The secret parameter moved to the end of the generated params (`$7`). |
| Store contract | `internal/store/sso.go` | `UpdateSSOConnection` documents that a nil `clientSecretEnc` keeps the ciphertext the database holds when the update runs. |
| Handler | `internal/api/sso.go` | PATCH passes nil when the body has no `client_secret`, instead of the ciphertext it read at the start of the request. A metadata-only edit that read the row before `rotate-encryption-key` and writes after it no longer restores the old-key ciphertext. |
| Key out of errors | `internal/api/sso.go` | `ssoEncryptionKey`'s startup-config fallback reports `SSO_ENCRYPTION_KEY: invalid hex` without wrapping `hex.DecodeString`'s error, which quotes a character of the key. Same fix as `parseHexKey` and `decodeHexKey` in the previous commit. |

## Key implementation decisions

- The fix is in SQL, not in the handler alone: the value kept is the one the database holds at write time, so no read-then-write window remains for this column.

## Tests

- `internal/store/sso_test.go`: `TestSSOConnection_UpdateWithNilSecretKeepsStoredSecret` replaces the ciphertext behind the caller, then updates with a nil secret; the replaced ciphertext and the metadata change are both present. It failed before the fix with a NOT NULL violation on `client_secret_enc`. `TestSSOConnection_Update` now also asserts the new secret is stored.
- `internal/api/sso_test.go`: `TestPatchSSO_ClientSecret` (metadata-only PATCH keeps the stored bytes; PATCH with a secret stores a ciphertext that decrypts to it) and `TestSSOEncryptionKey_InvalidHexErrorOmitsKey` (failed before the fix with `invalid byte: U+0051 'Q'`).
- The interleaving itself (read, rotate, metadata update) is tested in `cmd/cvert-ops/rotate_test.go` with the rotation commit.

## Gotchas

- `sqlc generate` rewrote every generated file with LF in this CRLF checkout. Only `sso.sql.go` had content changes (`git diff --ignore-cr-at-eol --stat`); the rest were restored with one pathspec `git restore`.
- A nil `scopes` slice is also sent as NULL and violates `scopes NOT NULL`; callers always pass the merged scopes.

## Quality checks

- `go test ./cmd/cvert-ops/... ./internal/store/... ./internal/api/... ./internal/config/... ./internal/testutil/... -count=1 -timeout=600s`: all pass (run once over both commits' changes).
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues.
