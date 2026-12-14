# DBSC commit 3: /auth/refresh on the session model

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 5 (the execution table's commit 3).

## What was built

- **`refreshHandler` makes one `RefreshBrowserSession` call.** That call decides rotation, grace, reuse, closed session, disabled user and version mismatch under the session row's lock. The handler maps each outcome as the plan's table says, and an outcome it does not know answers 500.
- **Signing happens after the transaction commits.** If signing fails, the rotation stays committed without cookies and the user signs in again. Signing is HS256 with a secret held in memory, so a failure would be a programming error.
- **New security event `auth.closed_session_refresh`** (warning, details `session_id` and `confirmed`). It is written for a refresh token of a DBSC-confirmed, ended or idle-expired session. The answer is 401, and the user's other sessions are not revoked.
- **The reuse path changes on one point.** If incrementing `token_version` fails, the handler now answers 500 with no reuse event. The old code answered 401 and claimed a revocation that had not happened.
- **Removed:** `refreshUsedToken`, `refreshGrace`, `issueRefreshPair`, `Store.ConsumeRefreshToken` and `errRefreshTokenNotConsumable`.

## Tests

- **Moved tests.** Each `TestConsumeRefreshToken_*` test was deleted only after its `TestRefreshBrowserSession_*` replacement was checked against every invariant in the plan's mapping. None needed new assertions.
- **Interleaving tests.** These now hold the session row's lock instead of the user row's:
  - `TestRefreshLosesConsumeRace_*` keep all their assertions.
  - `TestRefreshConsumeFails_NoCookies` now uses a refusing test constraint, because the old deleted-user fixture would deadlock against the session lock.
- **`TestRefreshGrace_RefusesDisabledAccount`.** It builds its used-token fixture in raw SQL, reads the rows back to check the fixture, and checks the `auth.login_failed` event.
- **New tests:**
  - closed-session refresh after confirmation, with no revocation;
  - closed-session refresh after the session was ended;
  - the reuse increment failing;
  - the grace path's "session invalidated" detail.

## Reviews

The spec review found the task compliant. It accepted the store-error log line naming `user_id` from the verified refresh token, which keeps the replaced test's assertion.

## Verification

- `go test ./internal/api -run 'TestRefresh|TestLogout|TestDisabled'` passes: 28 tests, including `TestChangePassword_InvalidatesRefreshTokens`.
- `go test ./internal/store ./internal/secure` passes.
- `TestOpenAPISpec` passes.
- golangci-lint reports 0 issues.
