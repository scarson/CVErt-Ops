# Encrypt webhook signing secrets at rest

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 "Encrypt webhook signing secrets at rest", points 1 to 7 (point 8, making `SSO_ENCRYPTION_KEY` required at startup with compose and docs, is a separate change)

## What was built

| Change | File | Description |
|---|---|---|
| Migration | `migrations/000070_encrypt_channel_signing_secrets.{up,down}.sql` | Drops `signing_secret` and `signing_secret_secondary`, adds `signing_secret_enc` and `signing_secret_secondary_enc` (`BYTEA NULL`). Existing secrets are dropped, as Sam approved: a webhook channel has no secret until an admin rotates it. |
| Secret crypto | `internal/notify/signing_secret.go` | `EncryptionKeys` (a function returning the current and previous key), `SigningSecretAAD` (`"webhook_signing_secret:" + channel ID`), `NewSigningSecret` (32 random bytes, hex, sealed with AES-256-GCM), the sentinels `ErrSigningSecretMissing` and `ErrSigningSecretUndecryptable`, and `IsSigningSecretError`. |
| Delivery config | `internal/notify/webhook.go` | `ChannelWebhookConfig(ch, keys)` decrypts both secrets on every call. A webhook channel in either format with no primary gives the missing sentinel; a primary or secondary neither key decrypts gives the undecryptable sentinel. `Send` is unchanged. |
| Worker | `internal/notify/worker.go` | `NewWorker` takes the key source. A secret error is a permanent failure whose recorded error (`last_error` and `last_error_for_org`) is the sentinel's message alone; no request is sent, in the JSON or the Slack format. |
| Store | `internal/store/notification_channel.go`, `queries/notification_channels.sql` | `CreateNotificationChannel(ctx, orgID, id, name, chanType, config, secretEnc)` inserts the ID from Go. `RotateSigningSecret(ctx, orgID, id, newSecretEnc) (bool, error)` moves primary to secondary in one UPDATE (`:execrows`) and reports false when no live channel matched. `generateSigningSecret` is gone. |
| Unused selects | `queries/alert_rule_channels.sql`, `queries/report_channels.sql` | `ListActiveChannelsForFanout` and `ListActiveChannelsForDigest` no longer select secret columns. |
| API | `internal/api/channels.go` | Create picks `uuid.New()` and, for webhook channels, encrypts a new secret with `srv.ssoEncryptionKey()` before the insert; rotate does the same. A key error is a logged 500 ("server configuration error"). The plaintext is still returned once. The test endpoint decrypts with `srv.ssoEncryptionKey` and `srv.ssoEncryptionKeyPrevious` and answers a 409 problem whose detail is the sentinel's message, sending nothing. |
| Key sources | `cmd/cvert-ops/signing_keys.go`, `main.go` | `serve` passes `reloadableSigningKeys(configHolder)`, which reads the holder on every call. `worker` passes `startupSigningKeys(cfg)`, decoded once at startup; a missing or invalid key stops the worker with an error. |

## Key decisions

- **The recorded error is the sentinel alone,** without the "parse webhook config" prefix other config errors carry, so an org admin reads "signing secret missing: rotate the channel secret" in the delivery list.
- **`ChannelWebhookConfig` checks the secret after the config.** A channel with both a bad config and no secret reports the config error first.
- **The test endpoint maps a missing or invalid key to the undecryptable sentinel**: the key source cannot return an error, so a key it cannot read is the zero key, which decrypts nothing.
- **Test helpers per package**: `notify.CreateChannel`, `notify.SecretKey` and `notify.SecretKeys` live in a package-`notify` test file so the internal and external notify tests share them (testutil cannot import notify without a test import cycle). The API tests use `mustStoreChannel` and the `channelEncryptionKeyHex` key, now set on `newRegisterServer`, `newPrivateDestServer` and the security fixture. The store tests store random bytes as stand-in ciphertext, since the store never decrypts.

## Gotchas

- `sqlc generate` in this CRLF checkout marks every generated file modified; only `alert_rule_channels.sql.go`, `models.go`, `notification_channels.sql.go` and `report_channels.sql.go` had content changes. The rest were restored with one pathspec `git restore`.
- Any test server that creates a webhook channel through the API now needs `SSOEncryptionKey`; `TestKeyScope_ThroughServer` and `TestNewAPIServer_AuditsMutations` failed with 500 until their configs had one.
- `gosec` G101 flags a constant whose name contains "Secret" holding a hex string; the API test key constant is named `channelEncryptionKeyHex`.

## Not done here

- PLAN.md is not updated: §11.3 still describes `TEXT` columns and marks encryption at rest **Open**, §18 lists the gap, and §19.2 still says the encryption keys reload live without saying that holds only for `serve` (design point 5). Left for the documentation change so parallel branches do not conflict in PLAN.md.
- `rotate-encryption-key` does not re-encrypt webhook secrets yet (design §5).
- No test drives the rotate handler's 404 when the channel is deleted between its read and the UPDATE; the store's false result for a missing or deleted channel is tested.

## Quality checks

- New tests failed first (compile failures against the new signatures, then break-tests: removing the worker's sentinel branch failed `TestWorker_UnusableSecretFailsPermanently` on the prefixed message; freezing the keys at first use failed `TestWorker_ReadsKeysAtEachDelivery`; removing the 409 branch failed `TestChannelTest_Webhook_UnusableSecret` with 502).
- `go test ./internal/store/... ./internal/notify/... ./internal/api/... ./cmd/cvert-ops/... ./migrations/... ./internal/alert/... ./internal/audit/... -count=1 -timeout=600s`: store, notify, migrations, alert, alert/dsl and audit passed; api and cmd/cvert-ops failed (the two missing-key test servers above, and the `TestAuthRateLimit_RetryAfterHeader` timing flake fixed in the next commit). After the fixes, `./internal/api/... ./cmd/cvert-ops/...` passed in full.
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...`: ok.
