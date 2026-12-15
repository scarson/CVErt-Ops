# DBSC commit 12: browser verification and the group D review fixes

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 14 (the execution table's commit 12), plus the fixes from the batch review of Tasks 11 to 14.

## Browser verification (Task 14)

The results are in `dev/plans/2026-12-13-dbsc-prototype-results.md`, section "Implementation verification, 2026-12-14". Summary:

- **Setup:** Chrome 158.0.8127.109 and Edge 159.0.4402.55, headless, a scratch profile per item, a scratch Postgres container. The run was 07:21 to 07:49 UTC. A follow-up from 08:08 to 08:17 UTC was built from a `git archive` export of `cb0328b9`, so the review fixers' edits in the worktree could not affect it.
- **Counts (first run):** 11 registrations and 19 refreshes, from the DevTools protocol event logs.
- **Observed in Chrome:** all eight plan items.
  - Renewals followed requests made in the last 120 s of each cookie's life.
  - RS256 registration and refresh, from a scratch build that offered only RS256.
  - Sign-in as another user, and the newer-session rule as it happens in real use.
  - Logout with an expired bound cookie.
  - Renewal before confirmation, through a DBSC refresh held by Chrome.
  - A server restart, and two forced 503 refreshes that Chrome treated as temporary.
  - The 403 challenge exchange, including after a browser restart, when Chrome has no cached challenge.
- **Provider sign-in (item 5)** ran with a local OIDC provider on `127.0.0.1`, which is cross-site from `localhost`. The start ended the earlier session with reason `sign_in`. Both callback shapes occurred: an uninterrupted redirect and a click on the provider's page. Chrome held neither callback for a refresh, and neither carried the old access cookie. The design does not depend on this.
- **Edge:** the same as Chrome for registration and a held refresh. Nothing else ran in Edge.
- **Not observed:** the GitHub and Google callbacks (real provider credentials are not used); a real provider's own sign-in and consent pages; an idle page not renewing; which cookie a late background refresh carried; concurrent refreshes from two tabs (the SPA serializes them); and in Edge, everything other than registration and a held refresh.
- The run found no server bug.

## Review fixes

The batch review ran three rounds: three parallel perspectives (regression, retention, tooling), a verification round, and a fresh read. Its findings and their fixes:

- **Password reset ends the earlier session (important).** The reset's pending-MFA branch (`internal/api/auth_password_reset.go`) now ends the browser session named by the request's access cookie, with reason `sign_in`, after the password update and before it issues the pending token. Before this, with DBSC, Chrome could renew the earlier user's session after the cookies were cleared, and that session's access token combined with the new pending token allowed MFA enrollment on the wrong account. Tests: `TestResetPassword_PendingStepEndsEarlierSession`, `TestResetPassword_PendingEndSessionFails_500`.
- **MFA enrollment refuses tokens of two users.** `resolveEnrollmentUserID` (`internal/api/auth_mfa.go`) answers 401 `pending-session-invalid` when a valid access token and a valid `mfa_enrollment_required` pending token name different users. The access token's account is read when the token is checked; the refusal comes before the pending token's account is read. Test: `TestEnrollment_RefusesAccessAndPendingTokensOfDifferentUsers`.
  - Two existing tests asserted the old behaviour, in which the access token silently won, and were converted on purpose: `TestTOTPSetup_IgnoresAnotherUsersPendingToken` became `TestTOTPSetup_RefusesAnotherUsersPendingToken`, and `TestEnrollmentConfirm_IgnoresOtherUsersPendingToken` was replaced by the table test.
  - The refusal also expires the pending cookie (`clearPendingTokenCookie`, path `/api/v1/auth`), so the signed-in user's next enrollment attempt succeeds instead of being refused again while the stale cookie lasts. Both tests check the expiry and then repeat the request without the pending cookie: TOTP confirm, email OTP confirm and TOTP setup succeed for the signed-in user. Email OTP setup is not repeated, because a successful setup sends mail and these test servers have no SMTP.
- **Retention.**
  - The challenge cutoff is the run's start minus one minute, so a challenge that has just expired is kept until the next run.
  - The deadline check is `!r.now().Before(deadline)`. With `After`, a deadline equal to the clock reading did not stop the run, and on Windows, where the monotonic clock advances in steps of 0.5 to 15.6 ms, `TestRunner_MaxRuntime` failed now and then. New `internal/retention/deadline_internal_test.go` pins the boundary.
  - Runner tests write to a local JSON logger instead of replacing the global one, and run in parallel again.
  - Tests pin the boundaries: a challenge expired 30 s ago is kept and one expired 2 minutes ago is deleted; a session ended 23 hours ago is kept and one ended 25 hours ago is deleted.
- **Development HTTPS.**
  - `scripts/dev-tls-cert.sh` checks for `openssl`, prints its output when it fails, removes partial files, and makes the certificate `CA:FALSE` with `extendedKeyUsage=serverAuth`.
  - The Vite variables are `DEV_HTTPS_CERT` and `DEV_HTTPS_KEY`. A `VITE_` prefix would expose them through `import.meta.env`. `web/vite.config.ts` reads the files only when serving the dev server (not for preview, and not under Vitest, which sets `VITEST`), resolves the paths from `web/`, and names a missing variable in its error. `web/vitest.config.ts` uses the callback form.
- **Operations.**
  - `deploy/grafana/alerts.yml`: `DBSCRefreshTemporaryFailures`, when more than 50% of DBSC refreshes over 5 minutes have outcome `temporary`, for 10 minutes. Checked with `promtool check rules`.
  - `deploy/grafana/dashboards/system-overview.json`: the panel "DBSC Requests by Outcome".
  - `docker/compose.yml` passes `DBSC_ENABLED`; `TestComposeCarriesDBSCEnabled` checks it.
- **Comments.** Stale mentions of a "logout-all" endpoint, which does not exist, are corrected in `internal/api/auth.go`, `internal/store/auth.go`, `internal/auth/jwt.go` and `auth_test.go`. The `pendingSessionUser` comment is corrected.
- **Generated:** `openapi.json` and `web/src/lib/api/schema.d.ts` (the reset-password operation reads the access cookie).
- **Docs.**
  - The runbook `docs/development/dbsc-local-testing.md`: safety warnings, a profile per run, macOS, `NoSessionMatch`, which Vite paths are in scope, the shared sign-in limiter, the challenge lost on a browser restart, and unambiguous step references.
  - `PLAN.md` §7.1 and §7.4: the reset and enrollment rules, and the alert.
  - `dev/implementation-pitfalls.md` AUTH-36: handing the browser to another identity; its rule is narrowed to MFA enrollment. Total 180.
  - `dev/testing-pitfalls.md`, and the plan's Task 11, 12 and 14 notes.
  - `dev/implementation-log/2026-12-14T0715Z-dbsc-commit-9-retention.md`: one wrong statement corrected.
  - New `dev/research-findings/browser-e2e-oidc-test-provider.md`: test OIDC providers for a future browser suite, with navikt/mock-oauth2-server recommended. `dev/deferred-features.md` §16 tracks that suite.
  - `dev/deferred-features.md` §17: the SSO issuer URL sends unguarded outbound requests. This predates the branch; the next commit fixes it.

## Changed with the review, not a finding

`TestCreateGroup_MalformedJSON` failed once with "bind: lacked sufficient buffer space" during a fixer's full `internal/api` run. The host had run out of ephemeral sockets. The second run passed.

## Checks

- V12 on the tree before the last round of fixes (08:29 to 08:35 UTC): `go test ./... -count=1 -timeout=600s`, 40 packages ok; web unit tests, 50 files and 696 tests passed; `golangci-lint run --allow-parallel-runners ./...`, 0 issues.
- After the last round of fixes (08:43 to 08:45 UTC): `go test ./internal/api -count=1 -timeout=600s` ok in 116 s; `golangci-lint run --allow-parallel-runners ./...`, 0 issues. The last fixes changed code only in `internal/api`; the rest were docs.
