# Hourly limits on account mails

> **Date:** 2026-12-25
> **Commits:** on `claude/mfa-code-limit`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Limit | `internal/store/mail_limit.go`, `mfa.go`, `password_reset.go`, `email_verification.go` | `CreateEmailOTPChallenge`, `CreatePasswordResetToken` and `CreateEmailVerificationToken` take the hourly limit. Each locks the user's row, counts the mails of its kind in the last hour and stores the next one, in one transaction. Over the limit it changes nothing and returns a `MailLimitError` with the wait |
| Rows of codes | `internal/store/queries/mfa.sql`, `internal/store/mfa_sign_in.go` | A code that is used, out of tries, replaced or ended by an MFA reset keeps its row, which counts, and cannot be used. The hourly cleanup keeps the row for a day after the code was sent |
| One request path for codes | `internal/api/auth_mfa.go` | `sendNewEmailCode` serves both the sign-in challenge and the email-code enrollment |
| Forgot-password | `internal/api/auth_password_reset.go` | Storing the token and sending the mail are background work after the answer |
| Documentation | `PLAN.md` §7.1, §7.4, §21.2; the notes on A10 in the phase 6 plan and the MFA coverage report | What the limits count, which code can be used, how long a row stays |

## Key implementation decisions

- **Every mail counts, used or not.** `.env.example` describes each setting as the most mails for a user in an hour. A user whose sign-ins each take an emailed code can therefore make five in an hour with the default. An authenticator app, a recovery code or a remembered device needs no mail.
- **`Retry-After` is the wait for the next mail:** the time until the oldest mail that counts is an hour old, or, when a lowered limit leaves more mails than it allows, until few enough count. The web app shows it.
- **No migration.** A code is ended by setting its `expires_at` to the epoch. The one query that finds a usable code already requires `expires_at > now()`, and `created_at`, which the count reads, is not touched.
- **The epoch, not `now()`.** `now()` is the start of the transaction, so for a transaction that started earlier a code ended at `now()` is unexpired. For the same reason sending a code also ends the earlier codes that have expired.
- **At most one code of a user is usable.** Using the last one up does not leave an earlier one to be found.
- **Lock order.** The user's row first, then the rows of codes or tokens, as in `ResetUserMFA` and `ResetPassword`. A sign-in holds its code's row and only inserts rows that reference the user, which the lock on the user's row does not block. No mail is sent inside a transaction.
- **Forgot-password looks the account up and answers.** The rest waits for a lock and takes several statements, which only an address with an account needs, so it runs after the answer.
- **The registration mail** passes a limit of 1, since it is the first to the account. A setting of 0 therefore still lets it out, and it counts toward the hour.
- **The day** a code's row stays is the margin that `password_reset_tokens` and `email_verification_tokens` have for the same purpose. A remembered device's row is deleted at its expiry.
- **Removed queries.** `DeleteEmailOTPChallenges`, `DeleteAllUserChallenges` and `DeleteChallenge` deleted rows that the limit counts, and `GetActiveEmailOTPChallenge` had no caller. The three count queries are queries for the times.
- **No new index.** The count reads one user's rows through the index on `user_id` that each table has. With 600,000 codes and 120 for each user it took 0.3 ms, and the hourly cleanup 94 ms.

## Gotchas

- A test that reads reset tokens after forgot-password answers must wait for the mail or call `finishBackground`.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** the tests of these limits, MFA, password reset and email verification pass. Deliberate changes to the code each fail at least one of them. The full suites run in CI on the pull request.
