# MFA challenge and forced password change refuse stale or disabled pending sessions

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Follow-up to the spec review of the sign-in-state work: two more endpoints accepted a pending token without the shared session check.

## What was built

| Change | File | Description |
|---|---|---|
| MFA challenge | `internal/api/auth_mfa.go` | `mfaChallengeHandler` calls `pendingSessionUser` after parsing the pending token, for both `totp` and `email_otp`. It checked neither `token_version` nor `disabled_at`, so a stale or disabled pending session got its pending token reissued and, for `email_otp`, an email code created and sent. It now gets the typed 401 (`urn:cvert:error:pending-session-invalid`). The user it returns replaces the handler's later user lookup for the email address. |
| Forced password change | `internal/api/auth.go` | The pending-token mode of `changePasswordHandler` calls `pendingSessionUser` in place of its inline `token_version` comparison, so a user disabled after sign-in whose last step is `password_reset` no longer sets a password and receives full tokens. The access-token mode is unchanged. |

## Decisions

- **Status and problem type** on the change-password pending path are unchanged for a version mismatch (401, pending-session-invalid, same detail). One change: a store error loading the user in that mode now answers that 401 (logged), as every other pending-session endpoint does, where it answered 500. The access-token mode still answers 500.
- **Coverage.** Every endpoint that reads the `mfa_pending_token` cookie now goes through `pendingSessionUser`: `mfa/challenge`, `mfa/verify`, `change-password` (pending mode), `mfa/totp/setup`, `mfa/totp/confirm`, `mfa/email-otp/setup`, `mfa/email-otp/confirm` (through `resolveEnrollmentUserID`), and `sign-in-state`.

## Quality checks

- New tests failed first (200 where 401 was expected), then passed:
  - `TestChangePassword_PendingResetRefusesDisabledUser`: a `password_reset` pending token for a user disabled after it was issued gets 401 with the problem type, no access or refresh cookie, no `refresh_tokens` row, and the password hash is unchanged.
  - `TestMFAChallenge_RefusesInvalidatedPendingSession`: for a disabled user and after a `token_version` increment, both `totp` and `email_otp` get 401 with the problem type, no Set-Cookie, and no email OTP challenge row.
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll|ChangePassword|Challenge|ForcedPassword' -count=1`: pass, 209 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
