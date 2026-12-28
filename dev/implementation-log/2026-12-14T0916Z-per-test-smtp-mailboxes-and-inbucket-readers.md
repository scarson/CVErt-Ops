# Per-test SMTP mailboxes and Inbucket readers

**Date:** 2026-12-14
**Branch:** `claude/test-audit-smtp-sink`
**Plan:** `dev/plans/2026-12-14-shared-smtp-sink-plan.md`, Phase 1 (test-suite audit, infra area, shared SMTP sink unit; finding INFRA-6)

## What was built

`internal/testutil/smtp.go` gains a private mailbox per test and the Inbucket readers, which until now existed only inside `internal/notify`'s test file.

- **`(*TestSMTP).NewMailbox(t)`** returns a `Mailbox`. Its `Name` is `mbx` plus 16 random hex digits (`crypto/rand`), and its `Address` is `<Name>@cvert-ops.test`.
- **`Mailbox` readers:**
  - `ListMessages(t)` lists the messages without waiting.
  - `WaitForMessages(t, n)` waits for at least n messages, 10 s overall.
  - `Message(t, id)` returns one message, headers included.
- **Error-returning cores.** The readers wrap `listMessages`, `waitForMessages` and `fetchMessage`, which return errors. Every request is capped at 5 s (`getJSON`). `waitForMessages` polls every 100 ms on a timer and gives the same diagnostic however its context ends: `mailbox <name>: want N messages, saw M: <ctx error>`.
- `NewTestSMTP` is unchanged.

## Findings confirmed by the run

- **Mailbox naming.** Inbucket names a mailbox by the address's local part, lower-cased, whatever the domain. `TestMailbox_NamedByLocalPart` sends to the upper-cased local part at another domain, and the mail arrives.
- **The headers field is `header`.** It is singular, as the pinned Inbucket model says. `TestMailbox_MessageHasHeaders` reads each message's own `X-Cvert-Test` value through it. `internal/notify/email_test.go` decodes `headers`, so its header-injection loop sees no headers. That was reported to the orchestrator for the alert-notify session and is not fixed here.

## Tests

`internal/testutil/smtp_test.go`:
- `TestNewMailbox_UniqueLowerCaseLocalParts` needs no container.
- Three container tests run on `NewTestSMTP` until Phase 2: `TestMailbox_ReceivesOnlyItsOwnMail` (with a positive `ListMessages` check), `TestMailbox_NamedByLocalPart` and `TestMailbox_MessageHasHeaders`.
- Two polling tests run against an `httptest` server: `TestWaitForMessages_PollsUntilCountReached` and `TestWaitForMessages_ReportsTimeout`.

## Quality checks

- Red: BUILD_FAIL (`20261214T091453Z-infra-smtp-p1-red.jsonl`).
- Green: 6 cases (`20261214T091526Z-infra-smtp-p1-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`.
