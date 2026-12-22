# Background work: retention, feeds, the job queue and shutdown

> **Date:** 2026-12-22
> **Branch:** `claude/background-work-fixes`

## What was built

| Change | Files | Description |
|---|---|---|
| Outcome only by the owner | `internal/store/jobs.go`, `internal/worker/pool.go` | Completing, failing or continuing a job matches the claim (`locked_by`, `locked_at`, `attempts`). A worker that lost its job logs a warning and writes nothing |
| Retention windows | `internal/config/config.go`, `internal/retention/runner.go` | -1 keeps data for ever and 0 is refused at start. A window over 100 years also keeps everything, and ages are counted back from the database's clock |
| Retention schedule | `internal/store/system_jobs.go`, `internal/notify/worker.go` | Checked at start and hourly; due when the last run recorded in `system_jobs_log` is a day old |
| More tables cleaned | `internal/store/queries/retention.sql` | Expired password reset and email verification tokens; invitations 30 days after acceptance or expiry |
| Archives | `internal/feed/archive.go`, `internal/feed/util.go` | A downloaded archive is unlinked as soon as it is open, so a killed process leaves nothing on disk |
| Feed pause | `internal/store/feed.go`, `internal/ingest` | Works before the first run and stops queued runs. Run now is still allowed |
| Shutdown | `cmd/cvert-ops/main.go`, `docker/compose.yml` | `serve` and `worker` let running jobs finish within `SHUTDOWN_TIMEOUT_SECONDS`; Compose waits 75 seconds before it kills the app |
| Feed staleness | `internal/ingest/feed_metrics.go`, `deploy/grafana/alerts.yml` | Gauges come from `feed_sync_state`, and the alert compares a feed with its own interval |
| Search index rebuild | `internal/merge/reindex.go`, `internal/worker/job.go` | Works in 30-second slices of one job; `worker.ContinueWith` |

No migration.

## Key implementation decisions

- **A continuation reuses the row.** A follow-up job with the same lock key cannot be enqueued while the first one runs, because the key's unique index covers `running`. Returning the row to `pending` keeps the key held, and the job ID that the API returned stays valid.
- **A continuation resets `attempts`**, so worker and attempt number no longer identify a claim. `locked_at` does.
- **An override of 0 for one org** is ignored with a warning, and the instance's window applies: refusing to start for one org's setting would stop every org.
- **A paused or unscheduled feed exports no interval.** The alert's comparison then has no right-hand side for that feed, so no list of exceptions is needed in the rule.
- **`system_jobs_log` holds the last retention run.** Rows in `job_queue` are themselves deleted by retention after a day.

## Gotchas discovered

- `promauto` registers on creation, so the scheduler's gauges are built per registry (`metrics.NewFeedStateGauges`) for tests to read them alone.
- sqlc rejected `@name::type` in a statement with `ON CONFLICT` ("edited query syntax is invalid"); `sqlc.arg(name)::type` works.
- Merging `dev` gave a file two `errors` imports without a textual conflict. Build after each merge.
- `go install` cannot build promtool, whose `go.mod` has `exclude` directives. Build it inside a copy of the module.

- A very large window overflows: pgx encodes a time as 64-bit microseconds without a range check, so a cutoff 999,999,999 days back arrived in PostgreSQL as a date in the far future and matched every row. `time.Duration` overflows after 292 years of hours.
- `pgxpool.Close` fails every later acquire, so a process must wait for its worker pool before it closes the database. Otherwise a running job can record neither its work nor its outcome.

## Measurements

Cleanup of a tokens table with no index on `expires_at` (PostgreSQL 18, 10,000 rows a batch, loaded machine): 505 ms for a batch with 200,000 expired rows waiting, 39 ms for 5,000 expired of 15,590 rows, 2 ms with nothing to delete. With an index the planner still chose a sequential scan for the second case. 100,000 invitations: 457 ms.


Index rebuild of 10,000 synthetic CVEs, batch size 200, on a loaded machine: 1,714 CVEs a second with one statement per CVE and 3,313 with one per batch when the rows were missing; 2,682 to 3,057 and 3,235 to 4,220 when they were unchanged.

## Quality checks

- **promtool:** `check rules` accepts `alerts.yml`. Rule tests covered a healthy, a stale, a paused, an on-demand and a never successful feed.
- **golangci-lint:** 0 issues on the changed packages. `go vet` is clean.
- **Tests:** `internal/config`, `internal/retention`, `internal/worker`, `internal/ingest`, `internal/feed`, `cmd/cvert-ops` and `docker` pass whole. In `internal/store`, `internal/api`, `internal/notify` and `internal/merge` the tests of the changed code pass. The whole suites run in CI on the pull request's head.
