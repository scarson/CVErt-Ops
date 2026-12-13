# Webhook signing secret: the primary decides, and review fixes

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2; code-quality review of the webhook signing secret encryption (commits `0f6fa5f4` to `a2ec3c0c`)

## What was built

| Change | File | Description |
|---|---|---|
| Primary decides | `internal/notify/webhook.go` | `ChannelWebhookConfig(ch, keys, log)` refuses a channel only for its primary: no primary gives the missing sentinel, a primary neither key decrypts the undecryptable sentinel. A secondary neither key decrypts is dropped, and the channel signs with the primary alone. |
| Cause logged | `internal/notify/webhook.go`, `signing_secret.go` | A decryption failure is logged as a warning with `channel_id`, `slot` (`primary` or `secondary`) and the crypto error; the returned text stays the bare sentinel. `decryptSigningSecret` returns the crypto error, which holds no key or secret bytes. The worker passes its logger, the API `slog.Default()`. |
| Config error prefix | `internal/notify/webhook.go`, `worker.go`, `internal/api/channels.go` | `ChannelWebhookConfig` prefixes its own config errors with `parse webhook config: `, so the worker and the channel test endpoint return its error as it is, without branching on the secret sentinels. |
| Key error logged | `internal/api/channels.go` | `srv.signingSecretKeys` logs a missing or invalid current key before using the zero key. `createChannelHandler` reuses its `ok` in place of a shadowing `var ok bool`. |
| Recovery tests | `internal/api/deliveries_test.go` | `TestRotateAndReplay_RecoversChannel` covers a channel with no secret and one whose secret is under a lost key: the delivery fails permanently with the sentinel, rotate and replay through the API, and the delivery arrives signed with the new secret and no secondary signature. It uses the shared receiver and signature helpers and `srv.signingSecretKeys`. |
| Other tests | `internal/api/channel_signing_secret_test.go`, `internal/notify/signing_secret_test.go`, store tests | Rotation with no encryption key answers 500 and leaves the stored secrets unchanged. Separate notify tests for an undecryptable primary and secondary check the log fields and that no plaintext is logged. The fanout and digest row types are checked by reflection for any field named `Secret`. Store test variables holding ciphertext are named `...SecretEnc`. |

## Key decisions

- **The primary decides** (decided by the coordinator): after a key is lost, rotation moves the unreadable primary into the secondary slot; refusing the channel for its secondary would leave rotation unable to recover it.
- `ChannelWebhookConfig` takes the logger as a parameter so the worker's log, which tests capture, gets the warnings.

## Quality checks

- New behaviour failed first: the notify tests did not compile against the old signature; with the secondary failure restored as an error, the lost-key case of `TestRotateAndReplay_RecoversChannel` failed (delivery `failed`, 0 requests). `assertNoSecretFields` failed on `GetNotificationChannelForDeliveryRow` in a throwaway test.
- `go test ./internal/notify/... ./internal/api/... ./internal/store/... -count=1 -timeout=600s`: all three packages pass.
- `golangci-lint run --allow-parallel-runners ./...`: 0 issues. `go build ./...`: ok.
