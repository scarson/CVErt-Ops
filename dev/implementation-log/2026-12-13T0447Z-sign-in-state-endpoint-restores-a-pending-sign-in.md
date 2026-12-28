# Sign-in-state endpoint restores a pending sign-in

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). After a GitHub, Google or SSO callback redirects to `/login?continue=1`, the SPA cannot read the HttpOnly `mfa_pending_token` cookie, so it needs an endpoint that reports the pending steps.

## What was built

| Change | File | Description |
|---|---|---|
| Endpoint | `internal/api/auth_sign_in_state.go`, `internal/api/auth.go` | `GET /api/v1/auth/sign-in-state` (huma, operation `auth-sign-in-state`, tag `auth`). It checks the per-IP sign-in rate limit, validates the `mfa_pending_token` cookie (signature with the current or previous JWT secret, expiry, at least one pending step, `token_version` against the user row), refuses a disabled user, and answers `200 {pending, methods, email}`: steps and methods from the token, email from the user row. Every refusal is `401` with problem type `urn:cvert:error:pending-session-invalid`. It sets and clears no cookie. |
| Shared validation | `internal/api/auth_mfa.go` | `parsePendingToken` holds the parse and non-empty-steps check that `validatePendingToken` did before its first-step check; `validatePendingToken` now calls it. `pendingSessionUser` holds the user load and `token_version` check that `mfaVerifyHandler` and `validateEnrollmentPendingToken` each had. Status and problem type are unchanged for both callers. Two details changed: the enrollment path's unknown-user detail is now "invalid session" (was "authentication required"), and a store error loading the user is now logged before the 401. |
| Spec declarations | `internal/api/openapi_security.go`, `internal/api/key_scope_inventory_test.go`, `internal/api/openapi_test.go` | The route is an own-credential operation (`x-own-credential`), denied to watch-scoped API keys, and listed in the expected spec paths. |
| Generated files | `openapi.json`, `web/src/lib/api/schema.d.ts` | Regenerated: one new path, one new schema `SignInStateOutputBody`. |

## Decisions

- **Disabled users.** `AdminDisableUser` sets `disabled_at` only; it does not increment `token_version`. The version check therefore does not refuse a disabled user, so the handler checks `disabled_at` itself. `mfaVerifyHandler` and the enrollment endpoints do not check `disabled_at` (unchanged here).
- **Store errors** loading the user answer the same 401, as `mfaVerifyHandler` did; the SPA then asks the user to sign in again.

## Quality checks

- New tests failed first with 404, then passed: `TestSignInState_*` (valid cookie with pending, methods and email; current email after a change; enrollment step with no methods; eight refusal cases: missing, malformed, expired, other secret, unknown user, no steps, token version incremented, disabled user; and a GitHub callback, sign-in-state, MFA verify flow). The disabled case was break-tested: with the `disabled_at` check removed, it failed.
- `go test ./internal/api/ -run 'TestSignInState|TestOpenAPI|TestKeyScope|TestResponseEncoding|TestProviderSignIn|MFA|TOTP|EmailOTP|Pending|Login|ChangePassword|Enroll' -count=1`: pass, 301 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- `cd web && npm run type-check`: pass.
