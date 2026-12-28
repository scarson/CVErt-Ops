# Remember-device cookie reaches a provider callback: cookie-jar test

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). The remember-device cookie's path was widened to `/api/v1/auth` so the GitHub, Google and OIDC callbacks receive it; this test checks that path the way a browser applies it.

## What was built

| Change | File | Description |
|---|---|---|
| Test | `internal/api/provider_sign_in_test.go` | `TestProviderSignIn_RememberDeviceCookieReachesCallback`: one client with a `net/http/cookiejar` signs in with a password as a TOTP user, passes `POST /api/v1/auth/mfa/verify` with `remember_device: true`, then runs the GitHub init and callback. The callback must issue full tokens and record one `mfa.remember_device_used` event. The test never sets the cookie; the jar keeps what the server sent. |

## Key decisions

- The behaviour already existed (the cookie path change and the callbacks' remember-device check were committed earlier on this branch), so the test passed when written. To confirm it tests the path, the cookie's path in `issueRememberDeviceToken` was set back to `/api/v1/auth/login` for one run: the test failed (redirect to `/login?continue=1`, no access token). The file was restored with `git checkout`.
- GitHub only: the cookie path is the same for every callback, and the per-provider remember-device tests in the same file cover the callbacks' handling of a valid token.

## Quality checks

- `go test ./internal/api/ -run 'TestProviderSignIn_RememberDeviceCookieReachesCallback' -count=1`: pass; fails with the narrower cookie path.
- `go test ./internal/api/ -run 'Auth|Login|MFA|TOTP|OAuth|GitHub|Google|OIDC|SSO|Remember|Frontend|Provider' -count=1`: pass, 304 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
