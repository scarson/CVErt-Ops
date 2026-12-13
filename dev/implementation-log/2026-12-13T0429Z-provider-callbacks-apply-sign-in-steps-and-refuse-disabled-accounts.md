# Provider callbacks apply sign-in steps and refuse disabled accounts

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Before this change a user with TOTP enrolled, or under an MFA mandate, could sign in with GitHub, Google or SSO and skip MFA.

## What was built

| Change | File | Description |
|---|---|---|
| `finishProviderSignIn(w, r, user)` | `internal/api/oauth_helpers.go` | Ends a provider sign-in once the callback has resolved the user. A disabled account gets no tokens, one `auth.login_failed` event (warning, reason "account disabled") and a `302` to the SPA's `/login?error=account_disabled`. Otherwise it reads the `mfa_device_token` cookie, calls `signInSteps` and `issueSignInTokens`, adds the returned `Set-Cookie` values, and redirects `302` to `/login?continue=1` when steps remain or to the SPA root otherwise, both through `frontendURL`. |
| GitHub and Google callbacks | `internal/api/oauth_github.go`, `internal/api/oauth_google.go` | Provider code up to the identity upsert is unchanged; the token issue, last-login update, cookies and redirect are replaced by `finishProviderSignIn`. |
| OIDC callback | `internal/api/oauth_oidc.go` | State, nonce and token verification and the linked-identity lookup are unchanged; the tail is replaced by `finishProviderSignIn`, so it redirects like the others in place of answering `200` with `{"user_id": ...}`. |
| Tests | `internal/api/provider_sign_in_test.go` | Integration tests of the three callbacks against the simulated providers, table-driven over GitHub, Google and OIDC: TOTP user gets a pending session (`mfa_challenge`), no steps gives full tokens, an org `mfa_required_all` mandate gives `mfa_enrollment_required`, a valid remember-device token gives full tokens, a forced reset gives `password_reset`, and a disabled account is refused. Each asserts the exact `Location`, the cookies (expiring `access_token` at `/` and `refresh_token` at `/api/v1/auth` when pending), the pending token's claims, `refresh_tokens` rows, and the login security events for the user. All 18 subtests failed first. |
| Existing tests | `internal/api/oauth_github_test.go`, `internal/api/oauth_google_test.go`, `internal/api/oauth_oidc_test.go` | GitHub and Google root redirects are `http://localhost:5173/` (with a trailing slash, from `url.JoinPath` in `frontendURL`). `TestOIDCFlow_Success` expects `302` to `/` and checks the access token's user in place of the JSON body. |

## Key decisions

- **The identity upsert stays before the disabled check** for GitHub and Google: it only keeps the identity's email current and grants nothing, and moving it would change the provider-specific code this work leaves alone.
- **Lockout is not touched** by the callbacks: no password was tried. `issueSignInTokens` writes `auth.login_success` (with `pending` details when steps remain) and logs its own errors, so the callback writes only `500 internal error` when it fails.
- **Client IP:** `clientIPMiddleware` runs on the chi router ahead of every route, so `clientIP(r.Context())` works in these raw handlers; the tests assert `actor_ip` 127.0.0.1.
- The callbacks gained the security events and the disabled-account refusal they lacked; before this change they wrote no events and stored a refresh token for a disabled user.

## Quality checks

- `go test ./internal/api/ -run 'TestGitHub|TestGoogle|TestOIDC|TestIdentityLinking|TestAudit_IdentityLinking|TestProviderSignIn' -count=1`: pass, 64 test and subtest passes.
- `go test ./internal/api/ -run 'Auth|Login|MFA|TOTP|OAuth|GitHub|Google|OIDC|SSO|Remember|Frontend|Provider' -count=1`: pass, 303 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
