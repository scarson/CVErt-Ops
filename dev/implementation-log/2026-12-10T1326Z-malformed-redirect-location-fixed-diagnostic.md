# Webhook errors: a malformed redirect Location gives a fixed diagnostic

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the second codex review of PR 288: a relative `Location` echoing the webhook URL's path passed the scrub)

## What was built

| Change | Where |
|---|---|
| `redactErrorURL`: when the `*url.Error`'s wrapped error contains `failed to parse Location header` (the text Go 1.27's `net/http` client uses, which quotes the `Location`), the wrapped error is replaced by `errMalformedRedirectLocation`, `receiver answered a redirect with a malformed Location header`. The `*url.Error` shape and its masked URL stay, so the error reads `webhook POST: Post "https://host/***": receiver answered a redirect with a malformed Location header`. Other wrapped errors keep the URL-part scrub. | `internal/notify/webhook.go` |
| PLAN.md §11.3 errors bullet: the fixed diagnostic. | `PLAN.md` |

## Decisions

- The whole Go error is replaced rather than the scrub extended: a receiver can echo the path in forms no list of URL parts covers (relative, re-escaped, truncated), and the Location's content gives an operator nothing they need.

## Gotchas

- The URL-part scrub matched the path with its leading slash, so `Location: services/T0/B0/secret%zz` (relative to the request path) put the Slack credential into `last_error` and the log.
- A relative Location with the invalid escape only in its query parses, and Go then hands the 302 to the redirect policy, which returns it as a 302 `StatusError`; the test helper puts `%zz` in the path for that reason.

## Tests

- `TestSend_MalformedRedirectLocationHidesURLPath` is a table over absolute and relative echoed Locations, each with and without a query: the error equals `webhook POST: Post "<scheme://host>/***": receiver answered a redirect with a malformed Location header`, holds no `secret`, `services/` or `%zz`, and is still a `*url.Error`. It failed before the change on all four.
- `TestWorker_MalformedRedirectLocationHidesURLPath` queues one delivery per Location shape: `last_error` ends with the diagnostic and holds none of those strings, nor does the log. With the replacement disabled it failed on both shapes.

## Quality checks

- `go test ./internal/notify/ -count=1`: ok.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
