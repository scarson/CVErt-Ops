# Decide org suspension when an alert event is written

> **Date:** 2026-12-14
> **Commits:** `7e14e9fa` on `claude/suspension-at-event-write`
> **Plan:** `dev/plans/2026-12-14-suspension-decided-at-event-write.md` (Task 1: store and evaluator)

## What was built

| Feature | Files | Description |
|---|---|---|
| Suspension read at the write | `internal/store/alert_rule.go` | `RecordAlertEvent` and `ResolveAlertEvent` read the org's suspension with `GetOrgSuspendedForShare` after the feed lock. Lock order: feed lock, org row `FOR SHARE`, event rows. A suspend or unsuspend waits for a writer's share lock; a writer waits for an uncommitted suspend or unsuspend and reads its result. |
| `RecordAlertEvent` signature | `internal/store/alert_rule.go`, every caller and test double | `suppressDelivery` parameter removed; returns `(eventID, suppressed, err)`. The evaluator fans out only `eventID != uuid.Nil && !suppressed`. |
| `RecordSuspendedOrgAlertEvents` | `internal/store/alert_rule.go` | Writes a page with delivery suppressed only while the org is still suspended at the write; otherwise writes nothing and returns `orgSuspended = false`. Shares `recordSuppressedPage` and the `RecordActivationAlertEvents` SQL query with the activation writer, which suppresses whatever the org's state. |
| Resolution follows the write | `internal/store/alert_rule.go`, `internal/alert/evaluator.go` | `ResolveAlertEvent` reports a resolution to send only when the org is not suspended at the resolve; `evaluateRule` no longer checks the hint. A resolve error is returned as an evaluation error, so batch and EPSS hold their cursor. |
| Evaluator recording modes | `internal/alert/evaluator.go` | `evaluateRule`'s two bools became `eventRecording` (`recordEachMatch`, `recordSuspendedOrg`, `recordActivation`); `recordingFor(orgSuspended)` maps the load-time hint. Recording moved to `recordMatches`. A suspended-org page that finds the org active falls back to per-match recording (`cveExists`, then `RecordAlertEvent`). `matchCount` stays `len(matched)`. |
| Fire times follow write order | `internal/store/queries/alert_rules.sql` | Both upserts set a new event's `first_fired_at` and `last_fired_at` to `statement_timestamp()`. |

## Key implementation decisions

- **A mode type instead of two bools** — the plan left the shape open. Activation is the only caller that skipped resolution detection, so `recordActivation` implies it and the separate `suppressResolution` parameter was dropped.
- **The evaluator skips the suspended-org page call when a chunk has no matches** — this avoids a feed-lock transaction per rule per chunk with nothing to write. Resolution detection still runs for that rule. The store method also handles an empty page: it reads the suspension and writes nothing.
- **`ListActiveRulesForEvaluation`/`ListActiveRulesForEPSS` SQL comments and the `ActiveRuleRow` Go comment were updated in this commit**, not left for the docs task, because the old text ("org_suspended tells the evaluator to record ... with delivery suppressed") stopped being true with this change.
- **Store test helpers**: `recordMatch` returns `recordedFire{ID, Suppressed}`. `mustRecordMatch(..., suspendForWrite bool)` suspends the org for one write, fails the test unless the fire is reported as suppressed, then unsuspends the org. Existing tests that recorded suppressed fires keep what they assert this way. The activation-baseline cases in `TestResolveAlertEvent_ReportsNotifiableTransition` now seed through `RecordActivationAlertEvents` with an ingested CVE.

## Gotchas discovered

- **`WaitForLockWait` names**: sqlc keeps the `-- name:` line in the statement text, so `"GetOrgSuspendedForShare"` matches a writer waiting on the org row. `"UPDATE organizations SET suspended_at"` matches `AdminPatchOrg` waiting on the share lock.
- **`UPDATE organizations SET tier = tier`** still takes the row's `FOR NO KEY UPDATE` lock, which conflicts with `FOR SHARE`. The fire-order test holds the org row this way.
- **The PostToolUse formatter drops an import that an edit leaves temporarily unused**, here `generated` in `org_suspension_test.go`. It does not add the import back when a later edit uses it again, so restore it by hand.

## Quality checks

- **Red, step 1 (untouched branch):** store suspension tests failed for the reasons in the plan: suppression not applied, resolve reported while suspended, suspend did not wait, writer did not wait. The alert stale-hint tests failed for every path and both resolution directions. The resolve-error test showed run status `complete`, the cursor advanced, and `held_runs` 0.
- **Red, step 2a:** the fire-order test failed in both variants with B's `last_fired_at` and `first_fired_at` earlier than A's. Feed order was correct.
- **Green, step 2b:** fire-order test passed. **Step 3:** new page-method tests were red by compilation. A break-test that skipped the fallback failed both fallback tests.
- **go vet ./internal/... ./migrations/... ./cmd/...:** clean. **go build ./...:** clean.
- **golangci-lint run --allow-parallel-runners** on store, alert, api, migrations: 0 issues.
- **Tests at 7e14e9fa:** `./internal/store` ok (657 top-level tests), `./internal/alert` ok (121), `./internal/api` ok (1199), `./migrations -run FeedSeq` ok. Full suite not run.
