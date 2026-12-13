# Enrollment and change-password refuse access tokens of disabled or stale accounts

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Fix for a medium-severity finding of the second Codex review: handlers that read the access token cookie themselves accepted any unexpired JWT.

## What was built

| Change | File | Description |
|---|---|---|
| Account check | `internal/api/auth_mfa.go` | `accessTokenAccountActive(ctx, claims)` loads the user and is true only when the account exists, is not disabled, and is at the token's `token_version`. A store error counts as inactive (logged). |
| Enrollment | `internal/api/auth_mfa.go` | `resolveEnrollmentUserID`'s access-token branch uses it, so `mfa/totp/setup`, `mfa/totp/confirm`, `mfa/email-otp/setup` and `mfa/email-otp/confirm` treat such a token as no token: they fall back to a valid enrollment pending token, or answer the untyped 401 "authentication required" they give with no credentials. |
| Change password | `internal/api/auth.go` | The access-token mode of `changePasswordHandler` uses the same check. A disabled user with a valid access token and the right current password could change the password before (the new test answered 200). |
| Test fixture | `internal/api/auth_test.go` | `TestChangePassword_OAuthOnlyAccount` issued its access token at `token_version` 0 while the user row is at its default, which sign-in never does; it now issues the token at the user's version. |

## Decisions

- **Status.** The 401 matches what these handlers already answer without a usable credential, and what `RequireAuthenticated` answers for a disabled user (an untyped 401). `RequireAuthenticated` itself checks `disabled_at` (through `GetUserAuthStatus`) but not `token_version`; it is unchanged.
- **Not changed:** `resolveAccessTokenUserID`, used by `GET /auth/mfa/methods`, `DELETE /auth/mfa/methods/{method}` and `POST /auth/mfa/recovery-codes/regenerate`, still accepts any unexpired access token; the last two require the current password. `refreshHandler` is owned by another session.

## Quality checks

- New tests failed first (200 where 401 was expected), then passed: `TestEnrollment_RefusesAccessTokenOfDisabledOrStaleAccount` (`totp/setup` with an access token: 200 before, then 401 with no enrollment token and no credential after disabling the account or incrementing its `token_version`) and `TestChangePassword_RefusesAccessTokenOfDisabledUser` (401, password hash unchanged).
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll|ChangePassword|Challenge|ForcedPassword|ProviderSignIn|TestOpenAPISecurity|TestFull|TestPasswordReset|TestConcurrentRecovery|TestLogout' -count=1`: pass, 240 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
