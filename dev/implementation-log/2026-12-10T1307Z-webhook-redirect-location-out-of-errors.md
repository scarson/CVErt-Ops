# Webhook errors: no URL path from a malformed redirect Location

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the first codex review of PR 288: a credential in a redirect `Location` reaching `last_error`)

## What was built

| Change | Where |
|---|---|
| `redactErrorURL(err, webhookURL)` masks `url.Error.URL` as before and also cleans the text of the error it wraps: the full URL and the URL without its scheme become the `RedactURL` form, and the path (as written and escaped, when longer than `/`), the raw query and the user info become `***`. The wrapped error is replaced by a plain error only when its text changed, so a timeout keeps reporting `Timeout()`. | `internal/notify/webhook.go` |
| PLAN.md §11.3 Errors bullet states that the wrapped cause is cleaned too, and why. | `PLAN.md` |

## Gotchas

- Go's client (`net/http/client.go`, `Client.do`) parses a 3xx answer's `Location` before calling `CheckRedirect`. A value that does not parse gives `failed to parse Location header %q: %v`, and the `%v` (a `url.Parse` error) quotes the value a second time. Redirects are refused by policy, but the policy never runs for such a value. A receiver that echoes the request path into `Location` therefore put the Slack webhook path into `last_error` and the log.
- Only echoes of the URL's own parts are masked. A receiver that echoes a fragment of the path (one segment alone) is not caught; the secret is the full path, and a segment of a Slack path alone is not the credential.

## Tests

- `TestSend_MalformedRedirectLocationHidesURLPath`: a receiver answering 302 with `Location: http://x/%zz<request URI>`, with and without a query. Before the fix it failed with the path in the error twice; after, the error still says `failed to parse Location header`, holds neither `secret` nor `/services/`, and is a `*url.Error`.
- `TestSend_TimeoutKeepsItsType`: a 50 ms client timeout against a receiver that never answers; the error is a `*url.Error` whose `Timeout()` is true.
- `TestWorker_MalformedRedirectLocationHidesURLPath`: the same receiver behind a stored webhook channel; `last_error` and the worker log hold neither `secret` nor `/services/`.

## Quality checks

- `go test ./internal/notify/ -count=1 -run 'TestSend_|TestRedactURL|TestErrorForOrg'`: ok.
- `TestWorker_MalformedRedirectLocationHidesURLPath` **did not run**: Docker's engine answered 500 to every request for the whole session.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
