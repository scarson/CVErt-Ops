# Disabled provider sign-in expires sign-in cookies; test cleanup

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Follow-up to the code-quality review of `finishProviderSignIn` and its tests.

## What was built

| Change | File | Description |
|---|---|---|
| Disabled refusal | `internal/api/oauth_helpers.go` | `finishProviderSignIn` sends `clearSignInCookies` when it refuses a disabled account, so a pending (`mfa_pending_token`, path `/api/v1/auth`) or enrollment (`mfa_enroll_token`, path `/api/v1/auth/mfa`) cookie from an earlier sign-in in that browser does not survive the refusal. It does not expire the access and refresh cookies. The test assertions failed first, for all three providers. |
| Redirect target | `internal/api/oauth_helpers.go` | `frontendURL` is called once per redirect (if/else), so a FRONTEND_URL that does not parse is logged once. |
| One cookie-expiry helper | `internal/api/auth_session_test.go`, `internal/api/provider_sign_in_test.go` | `cookieExpired(resp, name, path)` replaces the path-blind `cookieExpired` and the duplicate `cookieExpiredAt`. Its comment states what it checks (`MaxAge < 0`, the parsed form of a non-positive Max-Age, at the given path). The session-hygiene tests now assert each expiring cookie at the path its issuer uses. |
| Assertions | `internal/api/provider_sign_in_test.go` | `requirePendingSession` checks the pending token's MFA methods (`[totp]` for a TOTP user, none for a mandate or forced reset) and that no `refresh_tokens` row exists. The forced-reset test checks the login-success event; the remembered-device test checks one `mfa.remember_device_used` event per provider; the disabled test checks for no live token or pending cookie. `requireEventActor` holds the actor email and IP checks shared by the success and failure event assertions. |
| Jar test | `internal/api/provider_sign_in_test.go` | The login and MFA verify requests are built with `authedRequest` and sent with the cookie-jar client. |
| Key constant | `internal/api/auth_mfa_test.go` | Two more test servers use `testSSOEncryptionKey` in place of the identical literal. |

## Quality checks

- `go test ./internal/api/ -run 'TestProviderSignIn|TestGitHub|TestGoogle|TestOIDC|TestLogout|TestSession|TestMFA|TestTOTP|TestPendingLogin|TestFullLogin|TestEmailOTPSetup|TestIdentityLinking|TestAudit_IdentityLinking' -count=1`: pass, 130 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
