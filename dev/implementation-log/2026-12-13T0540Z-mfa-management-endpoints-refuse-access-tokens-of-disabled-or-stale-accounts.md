# MFA management endpoints refuse access tokens of disabled or stale accounts

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Follow-up to the access-token account check added to the enrollment endpoints and change-password.

## What was built

| Change | File | Description |
|---|---|---|
| Account check | `internal/api/auth_mfa.go` | `resolveAccessTokenUserID` takes a `ctx` and calls `accessTokenAccountActive`, so `GET /auth/mfa/methods`, `DELETE /auth/mfa/methods/{method}` and `POST /auth/mfa/recovery-codes/regenerate` refuse the access token of a disabled account, or one issued before a `token_version` increment, with the 401 "invalid or expired access token" they give an invalid token. Before, a disabled user with an unexpired access token could list methods, remove a method and regenerate recovery codes (the last two with the current password). |

`RequireAuthenticated` and `refreshHandler` are unchanged.

## Quality checks

- New test failed first (200 and 204 where 401 was expected, a method removed and the recovery codes replaced), then passed: `TestMFAManagement_RefusesAccessTokenOfDisabledOrStaleAccount`. For a disabled account and after a `token_version` increment, it checks that the methods list answers 200 before the change; after it, the methods list, regeneration and method removal answer 401, both credentials remain, and an original recovery code still verifies.
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll|ChangePassword|Challenge|ForcedPassword|ProviderSignIn|TestOpenAPISecurity|TestRecoveryCode|TestFull' -count=1`: pass, 245 test and subtest passes, no skips. `TestProblemResponsesDoNotEchoRequestData|TestPasswordReauth|TestRequireAuthenticated`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
