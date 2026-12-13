# Key change review fixes: Compose previous key, org-scoped channel test read, test coverage

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 (encrypt webhook signing secrets at rest) and §5 (`rotate-encryption-key` and TOTP secrets); first cross-model review round of the branch

## What was built

| Change | File | Description |
|---|---|---|
| Previous key in Compose | `docker/compose.yml`, `docker/compose.prod.yml` | The base app service passes `SSO_ENCRYPTION_KEY_PREVIOUS: ${SSO_ENCRYPTION_KEY_PREVIOUS:-}`, so the development stack can run the key change procedure. An empty value means no previous key everywhere it is read (`Config.EncryptionKeys`, the reload code, the API fallback). The production overlay's bare entry was removed: the base now carries it, as it carries `SSO_ENCRYPTION_KEY`. |
| Help text | `cmd/cvert-ops/rotate.go` | The procedure gives the full Compose invocation from `docs/deployment/production.md`, runs the command with `exec app /cvert-ops rotate-encryption-key` (the binary is `/cvert-ops` in `docker/Dockerfile`), and says a secrets file (`CVERTOPS_SECRETS_FILE`) that holds the keys must change in the same steps: a later reload sets every key the file gives a non-empty value. |
| Org-scoped channel test read | `internal/store/queries/notification_channels.sql`, `internal/store/notification_channel.go`, `internal/api/channels.go` | New `GetNotificationChannelWithSecrets(ctx, orgID, id)`: the same columns as the delivery read, filtered by org, in `withOrgTx`. The generated row converts to `NotificationChannelForDeliveryRow`, so `notify.ChannelWebhookConfig` is unchanged. The channel test endpoint uses it; `GetNotificationChannelForDelivery` (`withBypassTx`) stays the delivery worker's alone (implementation-pitfalls DB-17). |

## Tests

- `docker/compose_test.go`: `TestComposeCarriesBothEncryptionKeys` renders the development and production stacks with distinct current and previous keys; both reach the app. It failed first for the development stack (previous key absent).
- `internal/store/notification_channel_test.go`: `TestGetNotificationChannelWithSecrets_OrgScoped`, as the application role: the channel and its ciphertext for its own org; nil for another org and after soft delete. It failed first (method missing).
- `internal/api/channel_signing_secret_test.go`: `TestChannelTest_Webhook_SecretUnderPreviousKey` runs for the JSON and Slack formats.
- `migrations/encrypt_channel_signing_secrets_test.go`: after the first up, both ciphertext columns are filled; rerunning the up file keeps both. Break-tested: with a `DROP COLUMN IF EXISTS signing_secret_enc` added to the up file, the primary is lost and the test fails.
- `cmd/cvert-ops/startup_key_test.go`: `TestServeAndWorkerRefuseInvalidConfigBeforeDatabase` runs the serve and worker commands' `RunE` with a missing, malformed or all-zero key, or a short `JWT_SECRET`, and a `DATABASE_URL` on a closed port. Each returns the configuration error within 2 seconds. Break-tested: with `validateConfig` removed from both commands, every serve case and the worker's JWT case fail after 10 seconds with `database: context deadline exceeded`. The worker's key cases still pass that mutant because `startupSigningKeys` refuses the key too, before the database; the JWT case covers the worker's `validateConfig` call.
- `cmd/cvert-ops/rotate_test.go`: `TestRotateEncryptionKey_MixedKeysAndRerun` starts with the SSO secret and one channel's primary under the new key and the rest (that channel's secondary included) under the old key, runs twice, and after each run checks the counts and that every value decrypts with the new key alone. Break-tested: decrypting with the previous key only fails it.

## Gotchas

- `sqlc generate` again rewrote every generated file with LF; only `notification_channels.sql.go` had content changes, and the rest were restored with one pathspec `git restore`.

## Quality checks

- `go test ./docker/... ./cmd/cvert-ops/... ./internal/api/... ./internal/store/... ./migrations/... -count=1 -timeout=600s`: all five packages pass.
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...`: clean.
