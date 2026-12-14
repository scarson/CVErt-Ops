# DBSC commit 9: retention for browser sessions and DBSC challenges

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 11 (the execution table's commit 9).

## What was built

- Two batched cleanup queries in `internal/store/queries/retention.sql`, with store wrappers in `internal/store/retention.go`. Both run in `withBypassTx`, like the `CleanupRefreshTokens` wrapper they copy.
  - `CleanupDBSCChallenges` deletes challenges whose `expires_at` is before the cutoff, used or not.
  - `CleanupBrowserSessions` deletes sessions whose `COALESCE(ended_at, idle_expires_at)` is before the cutoff and that have no refresh token, used or unused, expiring at or after the cutoff. Each deletion cascades to the session's tokens and challenges.
- `internal/retention/runner.go` runs them right after the `refresh_tokens` cleanup:
  - Challenges use the cutoff `start`.
  - Sessions use `start - 24h`.
  - The refresh-token cleanup must run first, or a session whose tokens expired would wait one more run.
- An ended session is kept for at least a day and until its last refresh token expires, because logout retires tokens without shortening their expiry. Its end reason stays available for investigation, and its browser's refresh is answered with termination until then.

## Tests

- Store tests (`internal/store/retention_test.go`) cover:
  - the cutoff boundaries: a challenge exactly at the cutoff is kept and one a microsecond before is deleted, and a session ended exactly at the cutoff is kept;
  - a used, expired challenge;
  - a session kept by an unexpired token and by a token expiring exactly at the cutoff;
  - a session whose token was retired by logout (`EndBrowserSession`) is still kept;
  - the cascade;
  - batch sizes 2, 1 and 0.
- `TestRunner_BrowserSessionsAndChallenges` pins the step order, the 24-hour session cutoff and the challenge cutoff:
  - It seeds a session whose token expired an hour ago, and a challenge that expired 10 s before the run.
- Break-tests, each failed as expected:
  - adding `AND rt.used_at IS NULL` to the guard;
  - moving the runner's challenge cutoff to `start - 60s`;
  - changing the guard's `>=`;
  - running the steps in the wrong order.
- Pristine output: three runner tests printed uncaptured WARN or ERROR lines before this commit. They were `TestRunnerRun_ReturnsCancelledContextError` (a context-cancelled warning per table), `TestRunner_MaxRuntime` and `TestRunner_ErrorIsolation`.
  - They now capture the default logger with `testutil.CaptureDefaultLog` (not parallel while capturing).
  - They assert the exact ordered list of WARN and ERROR lines, one per global table, the two new tables included.
  - Shared helpers in `runner_test.go`: `globalTables`, `captureRunnerLog`, `perTableLines`.

## Quality checks

- V9: `go test ./internal/retention ./internal/store -count=1` passed. Retention took 7.7 s, store 74.4 s.
- `golangci-lint run --allow-parallel-runners` on both packages: 0 issues.
- `sqlc diff` is clean.
- A read-only spec review found the task compliant. Its four optional points (used challenge, retired token, comment precision, runner challenge cutoff) are applied above.

## Notes

- `ORDER BY COALESCE(ended_at, idle_expires_at)` has no matching index, so each batch sorts the candidate sessions. This is negligible at current scale, and the order is the one the plan specified.
