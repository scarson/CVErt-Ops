# Channel test secondary signature test and key change help text

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2 (encrypt webhook signing secrets at rest) and §5 (`rotate-encryption-key` and TOTP secrets); second cross-model review round of the branch

## What was built

| Change | File | Description |
|---|---|---|
| Secondary slot test | `internal/api/channel_signing_secret_test.go` | `TestChannelTest_Webhook_SignedWithBothSecretsAfterRotation`, for the JSON and Slack formats: create a channel, rotate its secret through the API, call the test endpoint; `X-CVErtOps-Signature` verifies with the new secret and `X-CVErtOps-Signature-Secondary` with the one returned at creation. `assertSignatureHeaderVerifies` takes the header name; `assertSignatureVerifies` calls it for the primary header. |
| Help text | `cmd/cvert-ops/rotate.go` | Step 1: with more than one serve or worker process, stop them all before starting any with the new keys, because a process still on the old key fails deliveries whose secret a restarted process wrote under the new key. The Compose stack has one `app` service running serve. Shell-exported variables override `--env-file .env`, so unset both keys in the shell or keep them in step. After step 4, a value left under the old key shows as a decryption failure (channel test 409 and "signing secret cannot be decrypted with the configured keys"; TOTP verification 500 with "mfa-verify: verification error" and "decrypt TOTP secret" in the log), not as a rejected code; if restoring the previous key restores access, run the command again. |

## Tests

- The new API test closes a gap in the org-scoped `GetNotificationChannelWithSecrets` read: no test read its secondary column. Break-tested: with the generated query selecting `NULL::bytea AS signing_secret_secondary_enc`, both subtests fail with an empty secondary header. The generated file was restored with `git checkout`.

## Quality checks

- `go test ./internal/api/ -run 'TestChannelTest' -count=1`: pass.
- `go test ./cmd/cvert-ops/ -run TestRotate -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./cmd/cvert-ops/...`: 0 issues.
