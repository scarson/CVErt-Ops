# Email tests use the shared SMTP sink

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-email-shared-smtp`
> **Context:** test-suite audit, alert-notify area, unit U-notify-mail (finding AN-25). It adopts `testutil.SharedSMTP` from PR #389 and follows the header-injection fix in PR #393.

## What was built

| Change | File | Description |
|---|---|---|
| Shared sink | `internal/notify/email_test.go` | `TestEmailSend_BasicDelivery` and `TestEmailSend_SubjectHeaderInjection` take `testutil.SharedSMTP(t)` and a mailbox each (`NewMailbox`), in place of an Inbucket container per test. They now run in parallel |
| Attacker mailbox | same | The injection test's injected `Bcc:` names a second private mailbox in place of the fixed `attacker@evil.com`. In a sink shared by the whole binary, the empty-mailbox check then cannot be affected by another test |
| Readers removed | same | The file's own Inbucket readers and types (`waitForMessages`, `listMessages`, `fetchMessage`, `inbucketMessage`, `inbucketFullMessage`) give way to `Mailbox.WaitForMessages`, `ListMessages` and `Message` |

All assertions are kept: the non-empty header map, the Subject header and its collapsed value, the Bcc check, the CR and LF checks, and the empty attacker mailbox.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`. Each run had the four email tests plus the database-only control `TestRunClaimUntilAttempted_DeliveryAheadOfDatabaseClock`.

| Run | BasicDelivery | SubjectHeaderInjection | Control | Package |
|---|---|---|---|---|
| Before A (dev `0f650bd0`), `094812Z-email-shared-before` | 8.57 s | 5.38 s | 5.71 s | 20.49 s |
| After A, `094951Z-email-shared-after` | 2.07 s | 2.07 s | 5.40 s | 6.63 s |
| Before B, `095057Z-email-shared-before-b` | 1.74 s | 1.56 s | 4.11 s | 8.21 s |
| After B, `095108Z-email-shared-after-b` | 1.38 s | 1.38 s | 6.74 s | 8.33 s |

- **What the timings show.** The change replaces two Inbucket container starts with one shared start, so a cold binary saves one start. Before, the two tests ran one after the other with their own containers. They cost 1.6 to 8.6 s each across these runs, depending on the host. In pair B the starts were fast and the Postgres container dominated, so the package time did not change.
- **diff-cases:** SAME. **`--race --count 3`:** PASS (`095033Z-email-shared-race3`).
- **Break tests** (each restored with `git checkout`):
  - a `Bcc` header written directly in `EmailSend`: red on "Bcc header must not appear" (`email-shared-break-bcc-header`);
  - the subject's CR/LF stripping removed: red on the Subject value (`email-shared-break-sanitiser`).
- **golangci-lint** `--allow-parallel-runners ./internal/notify/...`: 0 issues.
