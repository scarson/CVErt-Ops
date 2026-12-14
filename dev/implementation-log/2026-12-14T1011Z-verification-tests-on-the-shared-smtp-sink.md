# Verification tests on the shared SMTP sink

## What was built

| Item | Description |
|---|---|
| `internal/api/mailbox_test.go` (new) | `newMailbox(t)`, a private random mailbox on the binary's shared sink (`testutil.SharedSMTP`). `wantMail(t, mbx, subjects...)` waits for that many messages and then requires exactly that many, with those subjects in any order and non-empty IDs; with no subjects, it requires an empty snapshot. `requireNewID` checks that every earlier message is kept and exactly one new one added. `requireSameIDs` checks the mailbox is unchanged. The verification and reset subjects are constants. |
| `newEmailVerificationServerWithSMTP` | Sends to the shared sink instead of starting its own Inbucket container (`NewTestSMTP`). Its signature is unchanged. |
| `TestResendVerification_Authenticated` | Registers with its mailbox's address. It requires the registration's verification email, then after the resend exactly two, one with a new ID. |
| `TestResendVerification_RateLimit` | After registration, exactly one email. After each accepted resend, one more with a new ID (2, 3, 4). After the 429, the same four. The token-count assertion stays. |
| `TestResendVerification_RefusesDisabledAccount` (`disabled_account_test.go`) | Its disabled user has a mailbox address, and the mailbox is empty after the refusal. |

## Key decisions

- No `To` header assertion: production mail goes to Bcc recipients only (`internal/notify/email.go:24-41`). Receipt in the test's private mailbox is the delivery evidence. Inbucket files mail by local part, so the domain is not checked.
- `TestResendVerification_SMTPFailure` is unchanged. Its dial to `localhost:19999` is refused at once ("actively refused it"), and the whole test took 0.65 s in `api-u3-before`, the same as tests that send nothing.

## Quality checks

- **Run** (`api-u3-p2`): the four verification tests PASS.
- **Breaks**:
  - `api-u3-break-verify-nosend`: `SMTPHost: ""` in the builder → `_Authenticated` and `_RateLimit` FAIL on the first wait (`auth_email_verification_test.go:224`, `:345`: "want 1 messages, saw 0"). `_RefusesDisabledAccount` PASSES. Restored with `sed` on the same line.
  - `api-u3-break-resend-noresend`: `_Authenticated` expects three emails → FAIL on the resend wait (`:247`, "want 3 messages, saw 2"), after the registration check passed. This shows the wait catches a missing delivery, not the ID comparison. Restored.
  - `api-u3-break-smtpfail-reachable`: `TestResendVerification_SMTPFailure` pointed at the sink, with a mailbox address for registration, lookup and login → FAIL at `:468` ("resend claims email sent on SMTP failure"). Restored from a saved copy; `git diff` shows only the intended changes.
- `go vet ./internal/api/`: clean.
