# Keep encryption keys out of hex decode errors

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 (encrypt webhook signing secrets at rest), point 8 ("The key becomes required"); spec review of the commit that made `SSO_ENCRYPTION_KEY` required for serve and worker

## What was built

| Change | File | Description |
|---|---|---|
| Key out of errors | `cmd/cvert-ops/rotate.go` | `parseHexKey` reports `<VAR>: invalid hex` without wrapping `hex.DecodeString`'s error, which quotes the first character of the key that is not hex (for example `invalid byte: U+0051 'Q'`). `validateConfig` prints this error at every serve and worker start with a mistyped key. |
| Key out of errors | `internal/config/reloadable.go` | `decodeHexKey`, used for the startup and reload values of `SSO_ENCRYPTION_KEY` and `SSO_ENCRYPTION_KEY_PREVIOUS`, had the same wrap and is fixed the same way. |
| Comments | `cmd/cvert-ops/main.go`, `internal/config/config.go` | The `validateConfig` and `SSOEncryptionKey` comments said the commands that start without the key "never decrypt". `doctor`'s encryption sentinel check decrypts with the key, and `migrate` reads `config.LoadMigration`, not `Load`. The comments now say the key is optional for commands that do not need it to start. |
| Whitespace | `docker/compose.prod.yml` | Restores the header's `CADDY_HOST` line, which the previous commit had changed by one space. |

## Tests

- `cmd/cvert-ops/rotate_test.go`: `TestParseHexKey_InvalidHexErrorOmitsKey`. A 64-character key ending in `QW` must give an error with no `Q`, `W` or `U+`, and the error must name the variable and say "invalid hex". It failed before the fix with `TEST_KEY: invalid hex: encoding/hex: invalid byte: U+0051 'Q'`.
- `internal/config/reloadable_test.go`: `TestDecodeHexKey_InvalidHexErrorOmitsKey`, the same check for `decodeHexKey`. It failed before the fix in the same way.

## Gotchas

- `internal/api/sso.go` decodes `srv.cfg.SSOEncryptionKey` itself when the reload holder has no key, and wraps the decoder's error in the same way. This change does not touch it. Its error appears only if serve starts with an invalid key, which `validateConfig` now refuses.

## Quality checks

- `go test ./cmd/cvert-ops/ -run 'TestValidateConfig|TestParseHexKey|TestRotate' -count=1`: 15 top-level tests pass, 0 fail.
- `go test ./internal/config/ -count=1` and `go test ./docker/ -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./cmd/cvert-ops/ ./internal/config/ ./docker/`: 0 issues.
