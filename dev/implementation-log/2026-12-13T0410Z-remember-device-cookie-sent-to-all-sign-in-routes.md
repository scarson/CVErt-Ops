# Remember-device cookie sent to all sign-in routes

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). The GitHub, Google and OIDC callbacks will apply the MFA steps of password sign-in, including the skip for a remembered device, so they must receive the remember-device cookie.

## What was built

| Change | File | Description |
|---|---|---|
| Cookie path | `internal/api/auth_mfa.go` | `issueRememberDeviceToken` sets `mfa_device_token` with `Path=/api/v1/auth` in place of `/api/v1/auth/login`. Browsers then send it to `/api/v1/auth/oauth/github/callback`, `/api/v1/auth/oauth/google/callback` and `/api/v1/auth/oidc/callback`. |
| Test | `internal/api/auth_mfa_test.go` | `TestRememberDeviceCookie_Path` parses the issued `Set-Cookie` value and asserts the path. It failed first with the old path. |

## Key decisions

- **No code expires the cookie**, so there was no second path to change. A cookie issued earlier with the old path stays in the browser and keeps working for password sign-in until it expires; it is not sent to the callbacks.
- The other `/api/v1/auth/*` routes (register, invitations, password reset, MFA management) now also receive the cookie. None reads it, and it is HttpOnly.

## Quality checks

- `go test ./internal/api/ -run 'TestRememberDevice|TestLogin|TestMFAVerify' -count=1`: pass, 43 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
