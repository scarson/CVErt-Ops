# Fix review findings on one-statement alert event recording

> **Date:** 2026-12-14
> **Commits:** `359305c7`, `2dbc5db8` on `claude/atomic-match-recording`
> **Plan:** `dev/plans/2026-12-14-atomic-alert-event-recording.md` (fixes from a codex review of the finished branch)

## What was built

| Feature | Files | Description |
|---|---|---|
| Feed-lock observer | `internal/store/alert_event_feed_test.go` | `waitForFeedLockWaiters` takes the `TestDB` and reads `pg_locks` through the application role's pool, under a 30-second context deadline that also bounds each read. The lock holder and the writers use the superuser pool, so they cannot take the observer's connection |
| App-role reopen test | `internal/store/alert_event_feed_test.go` | `TestAlertEventFeed_AppRoleCanDrawPositions` keeps the inserted ID, checks the resolve closed the event, requires the reopen to return the same ID, and checks `times_fired` is 2 |
| Page reopen time | `internal/store/alert_event_activation_test.go`, `internal/store/alert_rule_test.go` | New `TestRecordActivationAlertEvents_ReopenTimeIsRecordingStatementStart`: a feed-lock holder forces the page transaction to wait, a trigger probe requires `last_fired_at = statement_timestamp()` on the reopen, the event keeps its ID and `first_fired_at`, and retention with a cutoff after the old fire keeps it. The trigger setup is the shared helper `installReopenTimeProbe`, also used by the per-event reopen-time test |
| Test CVE seeding | `internal/store/alert_event_activation_test.go` | The raw `INSERT INTO cves` helper is replaced by `ingestCVEs`, which ingests each CVE through `merge.Ingest` |
| Delivery wording | `internal/store/alert_rule.go`, `internal/store/queries/alert_rules.sql`, `PLAN.md` §10.4 | The comments and the PRD state the upsert's guarantee: for each insert or resolved-to-open transition exactly one concurrent caller receives the ID and is eligible to fan out. Fan-out runs after commit and a failure is logged, so delivery is not promised |
| Return per path | `PLAN.md` §10.4, `.claude/skills/pitfall-check/SKILL.md`, `.claude/skills/schema-review/SKILL.md`, `dev/implementation-pitfalls.md` §5 checklist | The conditional upsert for every match writer, `RETURNING id` for an individual match that may fan out, an affected-row count for a page recorded with delivery suppressed |
| DB-28 | `dev/implementation-pitfalls.md` | Separates the two failures (a split upsert loses the fire; a stale cleanup deletes a committed reopen whose caller may have fanned out), describes each forcing test as it works, and says a committed update protects a row when its newest version fails the age test |

## Key implementation decisions

- **The observer uses the existing app-role pool, not a dedicated connection** — the pool is separate from the superuser pool every writer and holder in these tests uses, and `pg_locks` and `pg_database` are readable by the application role. Capping the superuser pool at 4 connections in a local, uncommitted experiment, the four contention tests that call the helper passed.
- **Full-page seeding stays per-CVE** — the store has no batch ingestion method. Ingesting 1,000 CVEs one at a time through the merge pipeline brings `TestRecordActivationAlertEvents_FullPage` to 12.6 s (about 3.8 s of it shared database setup), within the 20-second budget.

## Quality checks

- Mutation check: changing the page query's `last_fired_at = statement_timestamp()` to `now()` makes the new page test fail (`reopens recorded = [false]`). The query file was restored with `git checkout` and regenerated; no mutation was committed.
- `go test ./internal/store -count=1`: pass (60 s). `go vet ./...`: clean. `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
- Full suite not run since `ba09e4fd`.
