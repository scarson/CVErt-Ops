# Record an activation page in one statement

> **Date:** 2026-12-14
> **Commits:** `b970d29d`, `6384b8ef` on `claude/atomic-match-recording`
> **Plan:** `dev/plans/2026-12-14-atomic-alert-event-recording.md` (Task 3: one statement records an activation page)

## What was built

| Feature | Files | Description |
|---|---|---|
| `RecordActivationAlertEvents` query | `internal/store/queries/alert_rules.sql`, `internal/store/generated/alert_rules.sql.go` | One `INSERT ... SELECT DISTINCT unnest(cve_ids), unnest(material_hashes) ... ORDER BY cve_id, material_hash ON CONFLICT DO UPDATE ... WHERE alert_events.last_match_state = false` (`:execrows`). It takes the place of the insert (`ON CONFLICT DO NOTHING`) and reopen (`UPDATE`) pair; `InsertActivationAlertEvents` and `ReopenActivationAlertEvents` are removed |
| Store method | `internal/store/alert_rule.go` | `RecordActivationAlertEvents` takes the org's feed lock, then runs the one query. Its doc comment names both callers (activation pages and suspended orgs' matches on the realtime, batch and EPSS paths) and the outcomes per match. It returns the number of events inserted or reopened, as before |
| Comments | `internal/alert/evaluator.go`, `internal/store/alert_event_activation_test.go` | `EvaluateActivation`, `evaluateRule` and the suppressed branch say the page is written in one statement; the test file's `ABOUTME` lines name the retention test |
| Retention test | `internal/store/alert_event_activation_test.go` | `TestRecordActivationAlertEvents_RetentionDeletesEventDuringPage`: an expired, resolved event, locked `FOR UPDATE` by a retention transaction, is deleted and committed while the page write waits on it |

## Key implementation decisions

- **`DISTINCT` over the paired `unnest` calls** — `ON CONFLICT DO UPDATE` refuses to affect one row twice in a statement, and a page can repeat a pair. The existing repeated-pair case in `TestRecordActivationAlertEvents_MatchesPerEventPath` covers it.
- **`ORDER BY cve_id, material_hash`** — row locks are taken in a fixed order. Writers of one org already serialize on the feed lock, so this matters only against retention, which skips locked rows.
- **Reopen time is `statement_timestamp()`**, matching `RecordAlertEvent`. No existing test compares an activation reopen's `last_fired_at` with a clock reading.
- **The test runs the page write with `startHeldCall`** — the generic helper in `internal/store/alert_rule_test.go` that `startRecordMatch` also uses: it runs the call in a goroutine with a 30-second deadline, and its cleanup rolls back the retention transaction and waits for the call. Here the result is a count rather than an ID.
- **The test's CVE is ingested with `ingestPatch`** — the page skips a pair whose CVE has no `cves` row, which would skip it before it could wait on the event.

## Gotchas discovered

- **The red failure showed both halves of the race** — the insert's `DO NOTHING` passed the locked row without waiting, the reopen waited on it and found it deleted, so the call wrote nothing and returned 0.
- **`WaitForLockWait(..., "alert_events", ...)`** matched the old `UPDATE alert_events` and matches the new `INSERT INTO alert_events`, so the test needed no change between red and green.

## Quality checks

- **Red** (two-statement code): `TestRecordActivationAlertEvents_RetentionDeletesEventDuringPage` failed with
  - `written = 0, want 1: the fire was lost when retention deleted the event`
  - `events for the pair = 0, want 1`
- **Green:** the five `TestRecordActivationAlertEvents_` tests pass. `go test ./internal/store -count=1` ok (651 top-level tests), `go test ./internal/alert -count=1` ok (116 top-level tests, including `org_suspension_test.go`, `activation_page_test.go` and `reopen_event_test.go`).
- **go vet ./...:** clean.
- **golangci-lint (`./internal/store/... ./internal/alert/...`):** 0 issues.
- `sqlc generate` changed only `internal/store/generated/alert_rules.sql.go` in content; the other generated files were restored. Full suite not run.
