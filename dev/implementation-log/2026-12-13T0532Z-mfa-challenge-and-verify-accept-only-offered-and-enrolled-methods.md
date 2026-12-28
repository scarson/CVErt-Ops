# MFA challenge and verify accept only offered and enrolled methods

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Fix for a high-severity finding of the second Codex review: an MFA method the user never enrolled could complete sign-in.

## What was built

| Change | File | Description |
|---|---|---|
| Method check | `internal/api/auth_mfa.go` | `mfaMethodAvailable(ctx, claims, method)` is true only when the pending token's `methods` list the method and the user still has a credential row for it. `mfaChallengeHandler` checks it for `totp` and `email_otp` before it reissues the pending token or creates an email code. `mfaVerifyHandler` checks it for `totp` and `email_otp` before the lockout check and code verification, and writes an `mfa.verify_failed` event with reason "method not available" when it refuses. `recovery` stays accepted for any pending MFA challenge: `VerifyRecoveryCode` matches only the user's own unused recovery codes. |
| Refusal | `internal/api/auth_mfa.go` | `400` with detail "MFA method not available for this sign-in", from `errMFAMethodNotAvailable`. |

Before the fix, a password holder for a TOTP-only account (and, with this branch, a GitHub, Google or SSO sign-in) could ask `mfa/challenge` for an email code and pass `mfa/verify` with it, so the inbox replaced the TOTP factor. The new tests reproduced this: `mfa/challenge` and `mfa/verify` with `email_otp` answered 200 for a TOTP-only user.

## Decisions

- **400, not the invalid-code 401.** The request names a method the sign-in does not offer; no code was checked, so it does not count toward the lockout and should not look like a wrong code. It matches the existing 400 "unsupported MFA method". The sign-in response already lists the offered methods, so the refusal discloses nothing new.
- **Both conditions.** The token's `methods` fix what the sign-in offered; the credential lookup catches a method removed after the token was issued.
- **Enrollment codes and sign-in codes share storage.** `/mfa/email-otp/setup` and `/mfa/challenge` both store the code with `CreateEmailOTPChallenge` (`mfa_challenges`, `challenge_type = 'email_otp'`), and both `/mfa/email-otp/confirm` and `/mfa/verify` check it with `VerifyEmailOTPChallenge`, which takes the newest active row for the user. No column tells them apart; the `challenge_type` CHECK constraint allows only `email_otp` and `remember_device`, so separating them would need a migration. After this fix, an enrollment code can pass `/mfa/verify` only when `email_otp` is offered and enrolled, where any email code proves the same thing (control of the inbox). A sign-in code can pass `/mfa/email-otp/confirm` only when `email_otp` is not enrolled (`checkNotAlreadyEnrolled`), and `/mfa/challenge` now creates sign-in codes only when it is enrolled. So no migration was written.

## Quality checks

- New tests in `internal/api/auth_mfa_methods_test.go` failed first, then passed: TOTP-only user, `mfa/challenge` with `email_otp`: 400, no Set-Cookie, no email code row; TOTP-only user, `mfa/verify` with `email_otp` and a code row stored for the user: 400, no tokens, no `refresh_tokens` row; three cases with a token issued directly (email code enrolled but not offered, email code removed after sign-in, TOTP removed after sign-in): 400 and no tokens; a user with both methods finishes sign-in with either. `TestMFAVerifyRecoveryCode` still passes.
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll|ChangePassword|Challenge|ForcedPassword|ProviderSignIn' -count=1`: pass, 228 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
