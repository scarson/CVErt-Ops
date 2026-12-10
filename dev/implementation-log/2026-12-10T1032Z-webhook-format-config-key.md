# Webhook format config key

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.1 (the `format` key in webhook channel config)

## What was built

| Feature | Files | Description |
|---|---|---|
| `format` in webhook settings | `internal/notify/channel_config.go` | `WebhookSettings.Format` (JSON key `format`, `omitzero`), constants `WebhookFormatJSON` and `WebhookFormatSlack`, and sentinel `ErrWebhookFormat` ("webhook format must be 'json' or 'slack'"). `CheckWebhookSettings` refuses any non-empty value other than the two; empty is allowed so rows stored without a format still load. The strict decoder refuses `Format`, `null` and non-strings as it does for the other keys. |
| Delivery-time format | `internal/notify/webhook.go` | `WebhookConfig.Format`; `ChannelWebhookConfig` maps a stored config with no format to `json`. |
| Format set from the URL | `internal/api/channels.go` | `withWebhookFormat` runs on create and PATCH of webhook channels, after validation and before the store write. A config without a `format` key gets `slack` when `url.Parse(url).Hostname()` equals `hooks.slack.com` ignoring case (exact host, not subdomains), else `json`. An explicit format is kept. |
| Error locations | `internal/api/channels.go` | `ErrWebhookFormat` and decode errors at JSON pointer `/format` (null, wrong type) report at `body.config.format`. |
| Format shown in responses and audit | `internal/audit/redact.go` | `RedactChannelConfig` passes `format` through when it is the string `json` or `slack`; any other value is masked as unknown keys are. `redactSecrets` already left `format` alone (not a sensitive key name). |
| API docs | `internal/api/channels.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | Create, PATCH and response `config` doc strings describe `format`, its default from the URL and that it is shown unmasked. |

## Key implementation decisions

- **The audit package imports `notify` for the two format names** instead of repeating the literals. `notify` does not import `audit`, so there is no cycle, and the allowed values have one definition.
- **`withWebhookFormat` re-encodes only when it adds the key.** It decodes with `decodeConfigObject` (numbers kept exact) and returns the submitted bytes unchanged when `format` is already present.
- **`resolveMaskedChannelConfig` needed no change.** `format` is never masked, so a PATCH that sends back the masked url with a changed format restores the stored url and keeps the new format (tested).

## Gotchas discovered

- **The worktree has no `web/node_modules`, so `npm run generate-api` fails** with "'openapi-typescript' is not recognized". The main checkout's `web/node_modules/openapi-typescript` is the same version as this branch's lockfile (7.13.0); running its `bin/cli.js` from the worktree's `web/` produced `schema.d.ts`.
- **A PATCH config without `format` is given the URL-derived default again**, because PATCH replaces the whole config. A client that edits a channel must send `format` back to keep an explicit choice that differs from the URL default (for example `json` on a Slack URL).

## Quality checks

- **golangci-lint** (`./internal/api/... ./internal/audit/... ./internal/notify/...`): 0 issues.
- **Tests:** `go test ./internal/notify/ -count=1 -run 'Config|Webhook'` pass; `go test ./internal/audit/ -count=1 -run Redact` pass; `go test ./internal/api/ -count=1 -run 'Channel|OpenAPI'` pass (86 top-level tests). Each failed before the implementation for the expected reason (missing symbols; no `format` in responses or stored config; format errors reported at `body.config`).
