# Slack test message on the channel test endpoint

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.4 (test endpoint sends a Slack-formatted message to a Slack channel)

## What was built

| Change | Files | Description |
|---|---|---|
| Payload by format | `internal/api/channels.go` | `testWebhookChannel` chooses the body after `notify.ChannelWebhookConfig`: `notify.SlackTestMessage()` when `cfg.Format` is `slack`, the JSON test body (`test`, `message`, `timestamp`) otherwise. Error handling and `notify.ErrorForOrg` are unchanged. |
| Test | `internal/api/channel_test_notification_test.go` | `TestChannelTest_Webhook_BodyFollowsFormat`: channels stored directly with `"format":"slack"`, `"format":"json"` and no format key are tested against one loopback receiver. The slack body has `text` and `blocks` and no `test` key; the other two get the JSON test body and no `blocks`. |

## Key implementation decisions

- **The test send is not paced.** It is one message, sent from the API process, so it does not go through the per-destination pacer the delivery worker uses.
- **No OpenAPI change.** The huma operation for the test endpoint has only a summary, which does not describe the body, so `openapi.json` and `web/src/lib/api/schema.d.ts` are unchanged.

## Quality checks

- **Tests first:** the slack subtest failed before the change: the receiver got the JSON test body (`test:true`, no `text`, no `blocks`).
- `go test ./internal/api/ -count=1 -run 'ChannelTest|OpenAPI'`: pass (82 tests and subtests, none failed or skipped).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
