# Disabled accounts get and use no credential

## What was built

A disabled account can no longer obtain or use any credential. Before this change the auth middleware, password sign-in, the provider callbacks, change-password and the MFA endpoints refused a disabled account, but several auth endpoints that read their cookies or tokens outside the middleware did not.

- `AdminDisableUser` increments `token_version` in the same `UPDATE` that sets `disabled_at`. Every refresh token and pending sign-in token the account holds stops working at once. Enabling the account again leaves the version where it is, so the user signs in again. A second disable of an already disabled account changes nothing (the `WHERE disabled_at IS NULL` guard).
- `refreshHandler` and its grace-window path (`refreshGrace`) refuse a disabled account with 401, issue and consume nothing, and write `auth.login_failed` with reason "account disabled" and method "refresh" (`refuseDisabledRefresh`). The check runs before the version check, so a refresh token from before the disable also leaves the event.
- `/auth/me`, invitation accept, resend-verification and the OIDC link callback use `accessTokenAccountActive`, like change-password and the MFA endpoints already did: a token whose account is disabled or at another `token_version` is refused as an invalid token.
- Forgot-password treats a disabled account like an unknown email (same 200, no reset token). Reset-password refuses a disabled account's token with the invalid-token 400, after consuming it, and sets no password and issues no pending token.

PLAN.md §7.1 now lists disabling among the actions that increment `token_version` and has a "Disabled accounts" list of every path and how it refuses.

## Paths checked

Every place in `internal/api` that issues or accepts a credential without going through `RequireAuthenticated`:

| Path | State before | Change |
|---|---|---|
| `POST /auth/login` | refused | none |
| GitHub, Google, OIDC callbacks | refused (PR #298) | none |
| `POST /auth/refresh` (normal and grace) | accepted | refuse, event |
| Refresh reuse after the grace window | issues nothing | none |
| `GET /auth/me` | accepted (no disabled or version check) | refuse |
| `POST /auth/change-password` (both modes) | refused | none |
| `/auth/mfa/*` (challenge, verify, enrollment, management) | refused | none |
| `GET /auth/sign-in-state` | refused (`pendingSessionUser`) | none |
| `POST /auth/invitations/{token}/accept` | accepted, joined the org | refuse |
| `POST /auth/resend-verification` | accepted, sent mail | refuse |
| `GET /auth/oidc/link-callback` | accepted, linked the identity | refuse |
| `POST /auth/forgot-password` | created a reset token | no token, same 200 |
| `POST /auth/reset-password` | set the password; issued a pending token when an MFA step remained | refuse with 400 |
| `POST /auth/verify-email` | accepted | none: it marks the email verified and issues no credential |
| `POST /auth/logout` | accepted | none: it only revokes |
| `POST /auth/register` | not applicable | none: it creates a new account |
| API keys (`tryAPIKeyAuth`) | refused (`IsUserEnabled` on the creator) | none |
| SCIM bearer tokens | not applicable | none: org-level, not a user's credential |

## Key implementation decisions

- **Version increment and per-path checks together** — Sam chose the increment (2026-12-13). The increment ends existing sessions; the `disabled_at` checks also refuse a token at the current version, which the tests use to exercise each check apart from the increment.
- **Refresh refusal detail is "session invalidated"** — the same detail as a version mismatch, so the refresh response does not say whether the account is disabled.
- **Reset-password consumes the token before refusing** — the token is single-use and the account is disabled; leaving it unconsumed would let it work after a re-enable, which the admin did not ask for.

## Gotchas discovered

- **The middleware does not check `token_version` for access tokens** — a stale access token keeps working on middleware routes until it expires (at most 15 minutes). Disabled accounts are unaffected because the middleware checks `disabled_at`. Left as is; noted as a follow-up.
- **Docker engine 500** — the engine answered `500 Internal Server Error` on `docker info` for a few minutes while another session ran tests. This session did not restart it, because that session's run was in progress; the coordinating session restarted Docker Desktop a few minutes later.

## Codex review

Rounds run in one `codex exec` session (`gpt-6.3-astra`). In both of the first two rounds codex declined to inventory the routes or certify the paths table above, so that table rests on this session's own reading of `server.go` and the huma registrations.

- Round 1: a repeated disable was untested; the store test now covers it.
- Round 2: the reset-password row overstated the earlier behaviour (a pending token was issued only when an MFA step remained); PLAN.md §7.1 called access tokens "fully stateless" though validation reads the user row; the `refreshGrace` comment said it "stores nothing". All three fixed. Declined: a finding that PLAN.md should say the security event is recorded only when an event writer is configured and is best-effort. The server binary always configures one, and every security event in PLAN.md is described the same way.

- Round 3: a test comment claimed the reset token was issued before the disable, though the fixture creates it after; the comment now says what the test does. Declined: (a) the new `accessTokenAccountActive` calls answer a store error with 401 rather than 500 — that fail-closed answer is the helper's design and matches the auth middleware; (b) reset-password's new user lookup can fail after the token is consumed — the hash and update steps that already follow the consume share that failure mode, and filtering disabled accounts in the consume query would leave the token usable after a re-enable. Codex left the concurrency question unanswered. This session's reading: a refresh racing a disable stores its new row at the old `token_version`, so it fails the next version check, and the access token it returns is refused by the middleware's `disabled_at` check. An invitation accept or reset that passed its check before the disable committed completes, as any request in flight does.

## Quality checks

- **golangci-lint:** 0 issues on `./internal/api/...` and `./internal/store/...`.
- **Tests:** ten new tests (`internal/store/admin_user_test.go`, `internal/api/disabled_account_test.go`) failed before the change for the intended reasons and pass after it. `go test ./internal/api/ ./internal/store/ -count=1` passes.
