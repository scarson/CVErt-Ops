# Alert runs that end, events judged as they are written, retention of open events

> **Date:** 2026-12-25
> **Commits:** on `claude/alert-run-ends`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Passes | `internal/alert/evaluator.go` | A batch or EPSS pass over the changed CVEs is cut into runs of 30 seconds. The cursor row holds the rule and the CVE that the pass reached. Cursor, held-run count and run rows are written on `worker.OutcomeContext` |
| Recheck | `internal/store/alert_rule.go`, `internal/store/queries/alert_rules.sql` | `RecordAlertEvent`, `RecordSuspendedOrgAlertEvents` and `ResolveAlertEvent` take an `AlertRecheck`, which judges the CVE again in the transaction that writes |
| Retention | migration 000080, `internal/store/queries/retention.sql`, `internal/store/retention.go` | `alert_events.resolved_at`. A resolved event goes by the age of its resolution. An open one goes only if nothing can resolve it |
| Rename | `internal/merge/pipeline.go` | `moveAlertEvents` locks the CVE's row under its former ID before it looks for events |
| Test cluster | `internal/testutil/postgres.go` | `autovacuum=off`, so every test binary seeds the same pages |
| Documentation | `PLAN.md` §10.3, §10.4, §21.2, §21.3, `docs/agents.md`, `docs/client.md`, the API description, `CLAUDE.md`, `AGENTS.md`, pitfalls NOTIFY-31 to NOTIFY-33 | |

## Key implementation decisions

- **A pass ends, so held runs count passes.** A run that stops after 30 seconds continues in the same job with `worker.ContinueWith` and does not touch the held-run count. The count goes up once for a pass in which a rule failed. Before the cut, a run that always hit the 10 minutes did the same first rules each time.
- **What counts as a failed rule.** A rule whose evaluation used up the job's time (`DeadlineExceeded`) counts. A cancelled context (shutdown) does not: the position is saved and the next run starts there.
- **The cursor moves to the start of the pass,** not to its end, so changes made while it ran are read by the next pass.
- **The rule's whole query decides again, not a hash.** The EPSS score, the watchlists and the rule's definition are not in `material_hash`, and a CVE can return to an earlier hash.
- **Lock order:** org's feed lock, org row, rule row, CVE row, event rows, delivery batch rows. The rule and CVE locks are share locks.
- **Activation pages are not judged again.** The CVEs that change during the scan are evaluated after it.
- **An open event can stay for years,** so three kinds are deleted at the window's age: of a rule that is deleted, disabled or in error for that long, of a CVE ID that no longer exists, and one that a later open event of the same rule and CVE at the current hash stands for. A suppressed event does not stand for a delivered one, because closing suppressed events alone sends no resolution.
- **Retention never waits.** It locks the event and its rule and skips rows that others hold. The lock on the rule keeps an activation from finding an event that retention is about to delete.
- **No index for open events that cannot resolve.** One statement a day reads them all: 3.1 s for 600,000.

## Gotchas

- The share lock on the CVE's row makes a rename wait, but a rename moves the events before it changes that row. An event committed during the wait, by an organization that had none for the CVE, stayed under an ID that no longer exists. A lock protects only what the waiting side reads after it.
- `org_id <> ALL($1)` with a null array is null, so a check for "events of any other organization" finds none if the list is a nil slice.
- golang-migrate applies only versions above the database's, so a migration 000079 that is merged after 000080 never reaches a database that is at 80. The next migration is 000081.
- `TestEvaluate_StaleResolveDoesNotLoseFire` expected a stale resolve to close a newer fire. It is `TestEvaluate_ResolvesBeforeFanoutDoNotLoseFire` and reaches the same state through a CVE that stops matching. `TestEvaluate_EventStoresCandidateSnapshot` is `TestEvaluate_EventStoresJudgedSnapshot`: the payload is of the version that was judged last.
- The failure of `TestWatchlistPackage_WorkDoesNotGrowWithItems` comes back exactly with a `VACUUM cve_affected_packages` after the 120th seeded advisory.

## Measurements

On a loaded development machine with 20,000 CVEs, a rule that matches about 5,000 of them for the first time took 22 to 24 s (17 to 19 s without the second evaluation). A repeated evaluation takes 0.2 to 0.6 s, since open events are not written. The second evaluation of one CVE reads the whole watchlist: with 2,000 packages or CPEs it added 6 to 10 ms for each match, and with 10,000 items it takes about 25 ms. Migration 000080 on 1,000,000 events, 900,000 of them resolved, took 53 s for the backfill and 2 s for the constraint and the index.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** each new behaviour has a test that failed first. A test runs merges, all evaluation paths and retention at the same time and checks what is left. `TestEvaluation_RecheckAgreesWithFirstReading` compares the second evaluation with the first for every field and operator of the DSL, regexes, watchlists and a suspended organization. Deliberate changes to the code, queries and migration each failed at least one test. The full suites run in CI on the pull request.
