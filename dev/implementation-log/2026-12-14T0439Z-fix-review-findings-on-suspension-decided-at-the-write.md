# Fix review findings on suspension decided at the write

> **Date:** 2026-12-14
> **Commits:** `8da322a4` on `claude/suspension-at-event-write`
> **Plan:** `dev/plans/2026-12-14-suspension-decided-at-event-write.md` (Task 1 review)

## What was built

| Feature | Files | Description |
|---|---|---|
| Uncommitted-change coverage for every writer | `internal/store/alert_event_suspension_test.go` | `TestEventWriters_WaitForUncommittedSuspensionChange` runs `RecordAlertEvent`, `ResolveAlertEvent` and `RecordSuspendedOrgAlertEvents` against an uncommitted suspend and unsuspend. It also holds the org's feed lock first, so each writer must wait on `LockAlertEventFeed` before `GetOrgSuspendedForShare`. |
| Page writers state their own steps | `internal/store/alert_rule.go` | The `onlyWhileSuspended` flag is gone. Each public page method opens its own transaction (feed lock; for the suspended-org method the share-lock read; then the write). The statement is `writeSuppressedPage`, which takes the matches. |
| Pristine test output | `internal/alert/org_suspension_test.go` | `evaluatorOver` builds on `newLoggedEvaluator` and returns the log buffer; the stale-hint and fallback tests assert it is empty. |
| Readability | `internal/alert/evaluator.go` | `alertEventMatches` replaces a closure; a comment marks the fallback after a suspended-org page finds the org active; `evaluateRuleInChunks` takes an `eventRecording`, and the batch call site calls `recordingFor`. |
| Test setup | `internal/alert/resolution_notification_test.go`, `evaluator_test.go` | `setBatchCursor` checks it updated one row; `backdateModified` also backdates `date_match_inputs_changed` and the resolve-error test uses it. |

## Gotchas discovered

- **Holding the feed lock before the uncommitted suspension change is what makes lock order testable.** With only the org row held, a writer that reads the suspension before taking the feed lock still waits on the org row and decides correctly. Holding the feed lock as well, and waiting for `LockAlertEventFeed` first, fails such a writer.

## Quality checks

- **Mutation checks** (each restored with `git checkout -- internal/store/alert_rule.go`, `git diff` empty afterwards):
  - share-lock read replaced by a plain read (`AdminGetOrgByID`) in all three writers: all six cases failed with "the operation running GetOrgSuspendedForShare returned before it waited on a lock".
  - share-lock read moved before the feed lock in all three writers: all six cases failed with "no LockAlertEventFeed statement waited for a lock within 10s".
- **go vet ./...:** clean. **golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/alert/...:** 0 issues.
- **Tests at 8da322a4:** `go test ./internal/store -count=1` ok (62.7s), `go test ./internal/alert -count=1` ok (198.0s). Full suite not run.
