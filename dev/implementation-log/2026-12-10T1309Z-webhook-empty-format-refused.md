# Webhook config: an explicit empty format is refused

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the first codex review of PR 288: `"format": ""` accepted and given the url default)

## What was built

| Change | Where |
|---|---|
| `validateWebhookConfig` (create and PATCH) refuses a webhook config whose `format` key is present with an empty string: 422 at `body.config.format` with `webhook format must be 'json' or 'slack'`, the message other invalid values get. Key presence is read with `decodeConfigObject`. An omitted `format` still gets the url default, and delivery still reads a stored config without the key as `json`; `notify.CheckWebhookSettings` is unchanged, since it serves stored configs too. | `internal/api/channels.go` |
| PLAN.md §11.1: an empty string is among the refused values. | `PLAN.md` |

The OpenAPI descriptions already list only `json` and `slack`, so no regeneration was needed.

## Tests

- `TestValidateWebhookConfig_FormatKey` (no database): `""` refused on a plain and a Slack url; omitted, `json` and `slack` accepted. With the check disabled it failed on both empty cases.
- `TestChannelConfig_ParseErrors` table (create and PATCH, database): two rows, `format ""` on a plain url and on a hooks.slack.com url, both 422 at `body.config.format`; the table's closing check confirms no refused PATCH changed the stored config.

## Quality checks

- `go test ./internal/api/ -count=1 -run TestValidateWebhookConfig_FormatKey`: ok.
- The create and PATCH table rows **did not run**: Docker's engine answered 500 to every request for the whole session.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
