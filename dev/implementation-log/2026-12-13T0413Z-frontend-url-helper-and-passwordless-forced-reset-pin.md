# Frontend URL helper and passwordless forced-reset pin

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). The GitHub, Google and OIDC callbacks will redirect to the SPA's `/login?continue=1` when sign-in steps remain, and to `/login?error=account_disabled` for a disabled account. This entry adds the URL builder they will use and pins an invariant the step computation relies on.

## What was built

| Change | File | Description |
|---|---|---|
| `frontendURL` | `internal/api/frontend_url.go` | `(srv *Server) frontendURL(path string, query url.Values) string` joins `path` to `FRONTEND_URL` with `URL.JoinPath` and sets the query. An empty path means the SPA root. Supported `FRONTEND_URL` shapes: `/`, `https://app.example.com`, `https://app.example.com/`; subpath hosting is not supported. An unparsable `FRONTEND_URL` logs an error and falls back to the API's own origin, which serves the SPA. No production code calls it yet; the callbacks will. |
| Tests | `internal/api/frontend_url_test.go` | Exact strings for the three shapes with an empty path, `/`, `/login?continue=1` and `/login?error=account_disabled`, and the fallback with its log line. |
| Forced-reset pin | `internal/api/admin_mfa_test.go` | `TestAdminForcePasswordReset_OAuthOnlyAccount` already asserted the `400`; it now also asserts the problem detail (`noNativeIdentityProblem`) and that `force_password_reset` stays false. |

## Key decisions

- **Join, never concatenate.** `FRONTEND_URL` defaults to `/`, and `"/" + "/login"` is `//login`, a network-path reference to a host named `login`.
- **The root of an origin without a trailing slash is returned with one** (`https://app.example.com/`), so every result has a path.
- **Why the forced-reset pin matters:** `signInSteps` adds the `password_reset` step whenever the flag is set, with no special case for accounts that sign in only through a provider. That is correct only while no admin endpoint can set the flag on an account without a password. The site-admin endpoint (`TestAdminResetPassword_OAuthOnlyAccount`) already asserted the flag; the org-admin endpoint now does too.

## Gotchas

- golangci-lint's `unused` does not flag `frontendURL` while only tests call it.
- `FRONTEND_URL` is not validated at startup.

## Quality checks

- The pin passed at once (it pins current behaviour). A break-test that set the flag before refusing made it fail on the new flag assertion.
- `go test ./internal/api/ -run 'Auth|Login|MFA|TOTP|EmailOTP|Lockout|Session|Remember|Refresh|Admin|Frontend' -count=1 -timeout=600s`: pass, 307 test and subtest passes, 0 failures.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
