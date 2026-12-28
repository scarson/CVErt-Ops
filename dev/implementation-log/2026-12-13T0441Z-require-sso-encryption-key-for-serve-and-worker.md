# Require SSO_ENCRYPTION_KEY for serve and worker

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 (encrypt webhook signing secrets at rest), point 8 ("The key becomes required") and the Config and Compose bullets under its Tests

## What was built

| Change | File | Description |
|---|---|---|
| Startup check | `cmd/cvert-ops/main.go` | `validateConfig`, which only `serve` and `worker` call, refuses a missing `SSO_ENCRYPTION_KEY` or one that is not 64 hex characters, and a set `SSO_ENCRYPTION_KEY_PREVIOUS` that is not valid. It reuses `parseHexKey` from `rotate.go`; the error names the variable and says `openssl rand -hex 32`. |
| Config comment | `internal/config/config.go` | The `SSOEncryptionKey` comment says what the key encrypts, that serve and worker require it, and that `Load` keeps it optional. |
| Compose | `docker/compose.yml`, `docker/compose.prod.yml` | The app service sets `SSO_ENCRYPTION_KEY: ${SSO_ENCRYPTION_KEY:?...}` beside `JWT_SECRET`, and both headers list the key as required. The production overlay no longer lists `SSO_ENCRYPTION_KEY` among its pass-through settings, as it does not list `JWT_SECRET`: the base file supplies both. `SSO_ENCRYPTION_KEY_PREVIOUS` stays an optional pass-through. |
| Smoke test | `docker/smoke-test.sh` | The generated env file gets a key from `openssl rand -hex 32`. |
| Example env | `.env.example` | `SSO_ENCRYPTION_KEY=` is an active, required entry. The previous-key comment no longer says to remove it after a few minutes, which was false once TOTP and webhook secrets used the key. |
| Docs | `README.md`, `docs/deployment/getting-started.md`, `docs/deployment/production.md` | First-run steps generate the key; environment tables and the security checklist list it as required. |

## Tests

- `cmd/cvert-ops/validate_config_test.go`: `TestValidateConfig_EncryptionKeys` (missing, not hex, too short, too long, invalid previous key; valid key and previous key accepted). Every other case gets a valid key, so each still fails for its own reason.
- `cmd/cvert-ops/auto_migrate_test.go`: `TestRunMigrate_RunsWithoutEncryptionKey` runs `runMigrate` against a `testutil.NewTestDB` clone with both keys unset.
- `internal/config/config_test.go`: `TestLoad_EncryptionKeyOptional`.
- `docker/compose_test.go`: `TestComposeRefusesToRenderWithoutEncryptionKey` (development and production, key unset and empty; the error names the variable and the command). The shared required-settings fixture and the `.env.example` first-run test supply a key; `TestProductionRenderCarriesOperatorSettings` checks the key reaches the production app container.

## Key decisions

- `startupSigningKeys` keeps its own key checks and error return, although `validateConfig` now runs first in `runWorker`: its tests cover them.
- The migrate and `Load` tests cover behaviour that already existed. The migrate test's failing-first check was by mutation: with `runMigrate` requiring the key, it failed with "SSO_ENCRYPTION_KEY is not set".
- `parseHexKey` wraps `hex.DecodeString`'s error, which quotes the first byte that is not hex. That byte of a mistyped key reaches the startup error; this is unchanged from `rotate-encryption-key`.

## Quality checks

- `go test ./cmd/cvert-ops/ ./docker/ ./internal/config/ -count=1 -timeout=600s`: all pass, no errors in the log.
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...` and `bash -n docker/smoke-test.sh` pass.
