# Plan for API-U3 and the API-U1 merge record

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u3-shared-smtp-plan.md` | Moves the `internal/api` mail tests to the binary's shared Inbucket sink (`testutil.SharedSMTP`, PR #389). Each test asserts receipt in its own random mailbox: exact count, subjects, and new message IDs for resends. The tests are the 3 on the verification SMTP builder and the 14 password-reset tests (3 of them in `disabled_account_test.go`). It also moves `TestResendVerification_SMTPFailure` to `127.0.0.1:1` if its dial is slow. A link check from the mail body is planned for when PR #404 merges, and is deferred otherwise. Phase 1 is claimed. |
| `dev/plans/2026-12-14-test-audit-api-u1-corpus-template-plan.md` | Marked shipped: PR #397 merged at `58efbcbc` after CI passed every job on head `c34cebb0`. |

## Key decisions

- **No `To` header assertion.** Production mail goes to Bcc recipients only (`internal/notify/email.go:24-41`). Receipt in the private mailbox is the delivery evidence. Inbucket files a message by local part only, so the recipient domain is not checked. The orchestrator accepted this and records the Bcc behaviour for Sam.
- **The link check follows the mailed link** to complete the reset or verification, as a user would; this is the orchestrator's preference. The database stores only a token's hash, so the link cannot be rebuilt from it.
- **Plan review:** two Astra rounds (turns 15 and 16).
  - Round 1 found the three `disabled_account_test.go` callers, the Bcc delivery, and the hashed tokens.
  - Round 2 found the resend loop's off-by-one (`2+i`) and the disabled forgot-password request body.

## Quality checks

- Docs only.
