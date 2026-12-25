# Hourly limit on emailed sign-in codes

> **Date:** 2026-12-25
> **Commits:** on `claude/mfa-code-limit`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Limit | `internal/store/mfa.go` | `CreateEmailOTPChallenge` takes the limit, counts the codes sent to the user in the last hour and stores the code, in one transaction under the lock on the user's row. Over the limit it changes nothing and returns `ErrEmailCodeLimit` |
| Rows of codes | `internal/store/queries/mfa.sql`, `internal/store/mfa_sign_in.go` | A code that is used, out of tries, replaced or ended by an MFA reset keeps its row, which counts, and cannot be used. The hourly cleanup keeps the row for a day after the code was sent |
| One request path | `internal/api/auth_mfa.go` | `sendNewEmailCode` serves both the sign-in challenge and the email-code enrollment |
| PLAN.md §7.4 and §21.2 | `PLAN.md` | What the limit counts, which code can be used, how long a row stays |

## Key implementation decisions

- **Every code sent counts.** `.env.example` describes `MFA_EMAIL_OTP_MAX_PER_HOUR` as the most sends for a user in an hour. A user whose sign-ins each take an emailed code can therefore make five in an hour with the default. The next request answers 429 with `Retry-After`. An authenticator app, a recovery code or a remembered device needs no mail.
- **No migration.** A code is ended by setting its `expires_at` to the epoch. The one query that finds a usable code already requires `expires_at > now()`, and `created_at`, which the count reads, is not touched.
- **The epoch, not `now()`.** `now()` is the start of the transaction, so for a transaction that started earlier a code ended at `now()` is unexpired.
- **At most one code of a user is usable.** Storing a code ends the earlier ones for good, so using the last one up does not leave an earlier one to be found.
- **Lock order.** The user's row first, then the codes, as in `ResetUserMFA`. A sign-in holds its code's row and only inserts rows that reference the user, which the lock on the user's row does not block.
- **The day** is the margin that `password_reset_tokens` and `email_verification_tokens` have for the same purpose. A remembered device's row is deleted at its expiry.
- **Removed queries.** `DeleteEmailOTPChallenges`, `DeleteAllUserChallenges` and `DeleteChallenge` deleted rows that the limit counts, and `GetActiveEmailOTPChallenge` had no caller.
- **No new index.** The count reads one user's rows through `idx_mfa_challenges_user_id`. With 600,000 rows and 120 for each user it took 0.3 ms, and the hourly cleanup 94 ms.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** the MFA tests of `internal/store` and `internal/api` pass. Each of 15 deliberate changes to the code fails at least one of them. The full suites run in CI on the pull request.
