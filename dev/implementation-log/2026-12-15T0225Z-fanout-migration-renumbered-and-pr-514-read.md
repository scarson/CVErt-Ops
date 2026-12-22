# Test-suite audit: fan-out migration renumbered; PR 514 read against the 5xx log record

Written at 02:25 UTC on 2026-12-15 by the campaign orchestrator.

## What changed

- `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 named the fan-out
  work's migration as `000071_alert_events_fanout_payload.*`. The fan-out
  session reported that it renumbered the migration to 000074 after merging
  `origin/dev`, because dev's browser-session migrations took 000071 to 000073.
  The file now names 000074.

## What the other sessions reported (no change made here)

- Fan-out session: its merge conflicts in `internal/notify` came from dev
  renaming `webhookClientTimeout` to `outboundClientTimeout`, not from pull
  request 409. Handoff-8 says all ten files changed on both sides were changed
  on dev by pull request 409 only. That statement was about which pull request
  touched the files, read from the fetched refs, and the fan-out session's
  report corrects the cause of the `internal/notify` conflicts. It started a
  database-backed run (the `migrations` package and targeted tests in
  `internal/api` and `cmd/cvert`).
- Agent-access session: pull request 514 (a middleware,
  `discardCredentialRequestID`, before chi's `RequestID` in
  `internal/api/server.go`) and pull request 516 (CLI rules commands in
  `cmd/cvert`) are open.

## Check: does pull request 514 keep the request ID on the 5xx ERROR record?

Read at head `d4192876`, not run. The `server.go` change adds one middleware
before `middleware.RequestID` and moves the response echo into a named
function, `echoRequestID`. The order of chi's `RequestID`, the echo and
`contextLoggerMiddleware` is unchanged, so a request still has an ID in its
context before the logger is built. When the supplied ID holds a credential,
the header is deleted and chi generates an ID. The ERROR record written by
`serverProblemWithoutErrorText` (pull request 482) therefore still carries a
request ID. The package check on dev after 514 merges is still owed.

Full suite: not run since `36c52358`.
