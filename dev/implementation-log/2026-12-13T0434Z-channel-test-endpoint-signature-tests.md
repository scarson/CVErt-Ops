# Channel test endpoint signature tests

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §2, Tests ("Delivery (worker and channel test endpoint, JSON and Slack formats)"); spec review of the webhook signing secret encryption

## What was built

| Change | File | Description |
|---|---|---|
| Signature test | `internal/api/channel_signing_secret_test.go` | `TestChannelTest_Webhook_SignedWithSecretFromCreation`: a channel created through the API, in json and in slack format, is tested; the receiver's `X-CVErtOps-Signature` is the HMAC-SHA256 of `timestamp.body` with the secret the create response returned. |
| Previous-key test | `internal/api/channel_signing_secret_test.go` | `TestChannelTest_Webhook_SecretUnderPreviousKey`: a secret encrypted under `SSO_ENCRYPTION_KEY_PREVIOUS` is decrypted by the test endpoint when the server has that key, and the request verifies with it. This exercises `srv.signingSecretKeys`. |
| Test server | `internal/api/channel_test_notification_test.go` | `newPrivateDestServerWithPreviousKey` sets the previous key; `newPrivateDestServer` calls it with none. |
| Comment | `internal/api/channels.go` | `testChannelHandler`'s comment said it always returns 200. It now names the 200, 502 and 409 answers. |

## Key decisions

- The tests cover behaviour that already existed, so their failing-first check was by mutation: with `signingSecretKeys` returning no previous key, the previous-key test got 409; with the test endpoint signing with a fixed secret, both formats of the signature test failed on the HMAC.

## Quality checks

- `go test ./internal/api/ -run 'TestChannelTest_|TestCreateAndRotateChannel_StoreEncryptedSecret' -count=1 -v`: 22 tests and subtests pass, 0 fail.
- `golangci-lint run --allow-parallel-runners ./internal/api/`: 0 issues.
