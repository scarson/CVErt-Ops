# One encryption key decoder, refusing the zero key

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 (encrypt webhook signing secrets at rest), point 8 ("The key becomes required"); code-quality review of the commits that made `SSO_ENCRYPTION_KEY` required and kept keys out of decode errors

## What was built

| Change | File | Description |
|---|---|---|
| Shared decoder | `internal/config/encryption_key.go` | `DecodeEncryptionKey(value, name)` decodes a 64-hex-digit key. It refuses an empty value, a character that is not a hex digit (reported by its 0-based index), a wrong length (reported as a character count), and the all-zero key. No error holds a character of the value. `Config.EncryptionKeys()` decodes the required current key and the optional previous key. |
| Callers | `cmd/cvert-ops/main.go`, `signing_keys.go`, `rotate.go` | `validateConfig` and `startupSigningKeys` call `cfg.EncryptionKeys()`; `rotate-encryption-key` decodes both keys with `DecodeEncryptionKey`, since both are required there. `parseHexKey` is deleted. `validateConfig` adds only `(generate a key with: openssl rand -hex 32)` to the decoder's error, so a length error states the requirement once. |
| Callers | `internal/config/reloadable.go` | The secrets-file reload and the startup values use `DecodeEncryptionKey`; `decodeHexKey` is deleted. A reload with an all-zero key now fails; an all-zero startup key is logged and not installed. |
| Callers | `internal/api/sso.go` | The startup-config fallbacks of `ssoEncryptionKey` and `ssoEncryptionKeyPrevious` use `DecodeEncryptionKey`. An empty fallback key now gives "SSO_ENCRYPTION_KEY is not set" rather than a 0-byte length error. |
| Callers | `internal/doctor/checks.go` | `StandardChecks` decodes the sentinel check's keys with `DecodeEncryptionKey`; an unset, invalid or all-zero key gives the zero key, as an unset or invalid key did. |
| Comments | `internal/api/channels.go`, `cmd/cvert-ops/main.go`, `cmd/cvert-ops/auto_migrate_test.go` | `signingSecretKeys` says why the zero key decrypts no secret (every decoder refuses it). `validateConfig` names the commands that call `config.Load` without needing the key. The migrate test's comment no longer mentions the migrate container, which it does not check. |
| README | `README.md` | The development setup loads `.env` into the shell (bash, and the PowerShell loader from CLAUDE.md) before running `migrate` and `serve`, which read only the process environment. |

## Why the zero key is refused

The code reads the all-zero key as "no key": `crypto.DecryptWithFallback` skips a zero previous key, `notify.EncryptionKeys` documents a zero previous key as none, `admin_doctor.go` passes a zero key to the doctor as unset, and `ssoEncryptionKey` skips a zero key in the reload holder. A configured all-zero previous key would silently disable fallback, and a zero current key would encrypt under a key anyone knows.

## Tests

- `internal/config/encryption_key_test.go`: valid keys (lower and upper case); each refusal with its exact message; `TestDecodeEncryptionKey_ErrorOmitsKey`, which probes with `~` and U+00E9 (not in any message) raw, in `%q` form and in `U+` form, at the end and the start of the value; `TestConfigEncryptionKeys`.
- `internal/config/reloadable_test.go`: `TestLoadFromSecretsFile_RefusesZeroSSOKeys`, `TestLoadFromConfig_IgnoresZeroSSOKeys`. The `decodeHexKey` leak test is removed; the decoder's leak test covers it.
- `cmd/cvert-ops`: `TestValidateConfig_EncryptionKeys` gains the all-zero cases and checks the length requirement appears at most once; `TestStartupSigningKeys` gains an all-zero case; `TestRunRotateEncryptionKey_RefusesInvalidKeys` covers the command's key checks (previous key unset or all zeros, current key all zeros). The `parseHexKey` tests are removed with the function; the decoder tests cover their cases.
- `internal/api/sso_test.go`: `TestSSOEncryptionKey_StartupKeyRefusals` replaces the leak test: the fallback returns the decoder's error for a non-hex and an all-zero key.
- `internal/doctor/doctor_test.go`: `TestStandardChecks_DecodesEncryptionKeys`, written before the refactor and passing before and after it.
- Each new caller test failed before its caller changed (the rotate test with "database: context canceled", the others by accepting the zero key or giving the old message).

## Key decisions

- serve and worker still decode the keys twice at startup (`validateConfig`, then `startupSigningKeys` in the worker), now through the one function `Config.EncryptionKeys`. Passing the decoded keys out of `validateConfig` would change its signature for both commands to save microseconds.
- The decoder scans for a non-hex character before checking the length: up to that character every byte is ASCII, so the reported index is a character index, and after the scan the byte length is the character count.

## Quality checks

- `go test ./cmd/cvert-ops/... ./internal/config/... ./internal/api/... ./internal/doctor/... -count=1 -timeout=600s`: all four packages pass; no errors in the log.
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...` passes.
