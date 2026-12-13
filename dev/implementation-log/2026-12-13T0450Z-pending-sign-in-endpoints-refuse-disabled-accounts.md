# Pending sign-in endpoints refuse disabled accounts

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Follow-up to the sign-in-state endpoint: an account disabled after sign-in started could still finish it.

## What was built

| Change | File | Description |
|---|---|---|
| Disabled check | `internal/api/auth_mfa.go` | `pendingSessionUser` refuses a user whose `disabled_at` is set, with the same 401 (`urn:cvert:error:pending-session-invalid`, detail "session invalidated — please log in again") as a `token_version` mismatch. `AdminDisableUser` does not change `token_version`, so the version check did not cover this. `mfaVerifyHandler`, the enrollment endpoints (through `validateEnrollmentPendingToken`) and sign-in-state all call it. Before this change, `mfa/verify` issued full tokens and a `refresh_tokens` row to a user disabled after password sign-in, and the enrollment endpoints accepted their pending token. |
| Sign-in-state | `internal/api/auth_sign_in_state.go` | The handler's own `disabled_at` check is removed; `pendingSessionUser` now does it. |

## Decisions

- **Detail text.** A disabled account gets the same detail as a version mismatch, so a pending-token holder does not learn that the account is disabled.
- **`clearEnrollmentPending` needs no check of its own.** Its two callers, `mfaTOTPConfirmHandler` and `mfaEmailOTPConfirmHandler`, pass the claims that `resolveEnrollmentUserID` returned in the same request, and those claims are non-nil only after `validateEnrollmentPendingToken` and so `pendingSessionUser` passed.
- **Out of scope:** `refreshHandler` does not check `disabled_at` either; another session is changing that handler. The access-token path of `resolveEnrollmentUserID` does not check it either (unchanged here).

## Quality checks

- New tests failed first (200 where 401 was expected), then passed: `TestMFAVerify_RefusesUserDisabledAfterSignIn` (valid TOTP code after the account was disabled: 401 with the problem type, no access or refresh cookie, no `refresh_tokens` row) and `TestEnrollment_RefusesDisabledUser` (`totp/setup` with an `mfa_enrollment_required` pending token: 200 before disabling, 401 with the problem type after). `TestSignInState_RefusesInvalidPendingSession/disabled_user` still passes.
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll' -count=1`: pass, 187 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
