# Dry-run time limit tested through both routes with a real statement timeout

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (codex review round 1: the HTTP time-limit test used a synthetic error).

## What was built

| Change | Where |
|---|---|
| `TestDryRun_StatementTimeoutAnswersTimeLimit`: a superuser transaction on the test database holds `LOCK TABLE cves IN ACCESS EXCLUSIVE MODE`; the saved and unsaved dry-run routes run as parallel subtests, each with a 30-second HTTP client timeout. Each candidate query waits until the evaluator's production 10-second statement timeout cancels it. Each route must answer 503 with problem type `urn:cvert:error:dry_run_time_limit`, no sooner than 10 s, and the log must hold exactly two `dry-run exceeded its time limit` warnings naming the org, and no error. The lock is released after the subtests. | `internal/api/dry_run_failure_test.go` |
| `dryRunFixture.postWith` sends a request with a given client; `postToOrg` calls it with the test server's client. | `internal/api/alert_rules_dry_run_test.go` |

## Decisions

- No production test hook was added: the test uses the 10-second production timeout, so it costs about 10 s (14 s with the fixture).
- The test is not parallel at the top level: it replaces the default logger to check the warning, and a parallel test would capture other tests' logs and race with their logger changes. Its two routes run in parallel with each other.

## Gotchas

- None.

## Quality checks

- The test covers behaviour already built, so red was shown by a break-test: with `dryRunTx` no longer wrapping SQLSTATE 57014 as `ErrDryRunTimeLimit`, both routes answered 500, two errors were logged and no warning, and the test failed. `dryrun_tx.go` was restored with `git checkout --` and the test passed (saved and unsaved each 10.02 s).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
