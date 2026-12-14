# DBSC commit 2: store operations for registration, renewal, confirmation and ending

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 3 (the execution table's commit 2).

## What was built

Seven queries in `internal/store/queries/browser_sessions.sql` and six store methods in `internal/store/browser_session.go`. They are not called from the API yet: Tasks 7, 8 and 9 wire them in.

- `OfferDBSCRegistration` stores a hashed registration challenge for a live session that is eligible. A session is eligible if it was never registered, or was registered but stayed unconfirmed past the lapse. No offer is made within the minimum interval of the previous one.
- `RegisterDBSCKey` consumes the registration challenge, which identifies the session, and stores the key. It also stores the first refresh challenge, which is sent to the browser in advance.
- `LoadDBSCKey` reads a session's key state without a lock.
- `IssueDBSCRefreshChallenge` stores a refresh challenge and keeps at most five unused.
- `RenewDBSCSession` checks the session and the user, then consumes the challenge and renews the session. At the first renewal it also confirms the session and retires the session's refresh tokens.
- `EndBrowserSession` ends a session and retires its refresh tokens. Ending a session that has already ended is a no-op.

Every method runs in one `withBypassTx`. Each takes the session row's lock before it writes anything, and takes every timestamp from its `now` parameter.

## Decisions not in the plan

- **Unknown session.** It answers:
  - `DBSCSessionEnded` from `IssueDBSCRefreshChallenge` and `RenewDBSCSession`;
  - `false` from `OfferDBSCRegistration`;
  - `nil` from `EndBrowserSession`.
- **Concurrent registrations.** When two registrations race with the same challenge, the second answers `DBSCAlreadyRegistered`, because the registered check precedes consuming the challenge. `DBSCChallengeInvalid` is the answer when anything else used the challenge.
- **Trimming on registration.** `RegisterDBSCKey` stores its advance challenge through the same helper as renewal, so it also trims to five unused challenges.

## Gotchas

- **sqlc ambiguity.** sqlc refuses the trim query's unqualified `session_id` in the subquery as ambiguous, so the query uses table aliases.
- **Disabled-user fixtures.** These set `disabled_at` with raw SQL, because `AdminDisableUser` also increments `token_version`. Without that, the disabled-user check would never be exercised separately from the version check.

## Reviews

The spec review found the task compliant. Two minor notes were applied:
- the `RegisterDBSCKey` doc comment now names the concurrent-registration case;
- the user_state test helper now fails when a session has no refresh token to check.

## Verification

V2 (`go test ./internal/store -count=1`) passes, 687 tests. golangci-lint reports 0 issues.
