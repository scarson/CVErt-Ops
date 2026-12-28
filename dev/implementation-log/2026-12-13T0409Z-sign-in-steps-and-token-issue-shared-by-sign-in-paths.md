# Sign-in steps and token issue shared by sign-in paths

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4): GitHub, Google and OIDC sign-in callbacks issue full tokens without the MFA steps of password sign-in. This entry covers the first step: the step computation and the token issue move out of `loginHandler` so the callbacks can call them.

## What was built

| Change | File | Description |
|---|---|---|
| `signInSteps` | `internal/api/auth.go` | `signInSteps(ctx, user, deviceToken) (pending, methods []string, err error)` returns the steps before full tokens: `mfa_challenge` (MFA credentials and no valid remember-device token; a used token writes `EventMFARememberDeviceUsed`), `password_reset` (`force_password_reset` set), `mfa_enrollment_required` (no MFA credentials and an MFA mandate applies). Errors are returned; the caller maps them. |
| `issueSignInTokens` | `internal/api/auth.go` | `issueSignInTokens(ctx, user, actorEmail, pending, methods) ([]string, error)` records the last login time, then issues the pending token (with MFA requirement reasons when an MFA step is pending) and expires the full-session cookies, or issues full tokens through `issueFullAuthTokens`. It writes `EventAuthLoginSuccess` with `actorEmail` as the actor and, when steps remain, the pending list in the details. It returns the `Set-Cookie` values; errors are logged and returned as a 500 problem. |
| `loginHandler` | `internal/api/auth.go` | Calls both. Lockout handling stays in `loginHandler`: the counter is reset only when no `mfa_challenge` remains. The success event keeps the typed email as its actor. |
| Log text | `internal/api/auth_mfa.go` | `issueFullAuthTokens` logs with the prefix `sign-in:` in place of `mfa:`, since password sign-in uses it too. |

## Key decisions

- **The success event and the last-login update are in the shared method.** The callbacks must write the same event as password sign-in; only the actor email differs (password sign-in uses the typed email, a callback the user's email), so it is a parameter.
- **The lockout counter is not in the shared method.** Callbacks try no password, so they do not touch it.
- **`issueFullAuthTokens` is reused for the full-token case** instead of a second copy of the access, refresh and refresh-token-row code.

## Quality checks

- `go test ./internal/api/ -run 'Auth|Login|MFA|TOTP|EmailOTP|Lockout|Session|Remember|Refresh|Admin|Frontend' -count=1 -timeout=600s`: pass, 292 test and subtest passes, 0 failures. The `loginHandler` tests are unchanged.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
