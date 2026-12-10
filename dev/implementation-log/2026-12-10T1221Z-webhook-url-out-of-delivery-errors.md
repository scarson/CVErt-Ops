# Webhook URL out of delivery errors and logs

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fixes from the security review of the Slack webhook format)

## What was built

The security review found that `notify.Send` wrapped the `*url.Error` from `client.Do`, whose text holds the full URL (`Post "https://hooks.slack.com/services/T…/B…/<secret>": …`). That text reached `last_error` (site-admin detail), the worker's warning logs and the channel test endpoint's log. For a Slack incoming webhook the URL is the credential.

| Change | Where |
|---|---|
| `RedactURL` (scheme and host, path as `***`; `RedactedValue` for a URL that does not parse) and `RedactedValue` move to `notify`; `audit.RedactURL` calls `notify.RedactURL` and `audit.RedactedValue` is `notify.RedactedValue`, so audit's API and tests are unchanged | `internal/notify/webhook.go`, `internal/audit/redact.go` |
| `redactErrorURL` replaces the URL of any `*url.Error` in an error with `RedactURL`'s form. `Send` applies it to the `client.Do` error and to the `NewRequestWithContext` error, whose `parse "<url>": …` text also holds the whole URL | `internal/notify/webhook.go` |
| PLAN.md §11.3 (Slack chunking, Errors bullet) says errors raised before an answer name the URL only by scheme and host, for either format | `PLAN.md` |

## Key implementation decisions

- **The `*url.Error` is changed in place** through `errors.As`. `client.Do` and `url.Parse` return a new error per call, so nothing else holds it, and any wrapping around it keeps working.
- **A URL that does not parse is withheld whole** (`[REDACTED]`), since its host cannot be separated from its path.
- **Only the URL is masked.** The rest of the error (dial address, DNS name, safeurl refusal) stays in `last_error` for site admins; `ErrorForOrg` still withholds it from org members.

## Quality checks

- New tests: `TestSend_ErrorHidesURLPath` (dial refused on a closed loopback port, unresolvable `.invalid` host, URL with a control character), `TestRedactURL`, `TestWorker_FailedDeliveryErrorHidesURLPath` (masked URL in `last_error` and in the captured "delivery failed" warning, path in neither). All failed before the change with the full path in the error.
- `go test ./internal/notify/ -count=1`: ok, 166 top-level tests pass.
- `go test ./internal/audit/ -count=1 -run Redact`: ok, 19 tests.
- `go test ./internal/api/ -count=1 -run Channel`: ok, 72 top-level tests.
- `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/audit/...`: 0 issues (after replacing `net.Listen` with `net.ListenConfig.Listen` for `noctx`).
