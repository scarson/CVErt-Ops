# Record alert events with their fan-out payload

> **Date:** 2026-12-14
> **Commits:** `89990c1f` (store), `705820cd` (evaluator) on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 3 Task 3 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Writers" first column, "Resolution leaves the payload", "Building the payload at fire time")

## What was built

| Feature | Files | Description |
|---|---|---|
| `RecordAlertEvent` stores the payload | `internal/store/queries/alert_rules.sql`, `internal/store/alert_rule.go`, `internal/store/generated/alert_rules.sql.go` | New `payload json.RawMessage` parameter, inserted into `fanout_payload` (`sqlc.narg(fanout_payload)::jsonb`, generated as `pqtype.NullRawMessage`). The method passes null when the share-lock read found the org suspended or the payload is nil. The conflict update sets `fanout_payload = EXCLUDED.fanout_payload`, so a reopen replaces any earlier payload |
| Page reopen clears a leftover payload | `internal/store/queries/alert_rules.sql` (`RecordActivationAlertEvents`) | The conflict update sets `fanout_payload = NULL`. A page fire is suppressed, so this keeps a reopen of an event with a leftover payload from violating the CHECK `alert_events_fanout_payload_not_suppressed` |
| Evaluation projection with the payload | `internal/alert/evaluator.go` | `evaluationColumns` (candidateColumns plus severity, CVSS v3, CVSS v4, EPSS, exploit and KEV flags), `matchedCVE` (a `cveSummary` plus `Payload`), `queryEvaluationCandidates`. `evaluateRule` uses it; `recordMatches` passes `m.Payload` to `RecordAlertEvent` |
| Callers and test doubles | `internal/alert`, `internal/api`, `internal/store`, `migrations` test files | The three `RecordAlertEvent` doubles pass the payload through; direct test callers pass nil |

## Key implementation decisions

- **`ResolveAlertEvent` is unchanged**: the design keeps a resolved event's payload so the fire's own fan-out can still claim it after a stale resolve.
- **The payload description comes from the candidate row's `COALESCE(description_primary, '')`**, which equals the dispatcher's `DescriptionPrimary.String` for a null description, so the JSON is the same (`TestEvaluate_NullAndZeroScoresMatchDispatcherJSON`).
- **Two commits.** The store commit has the evaluator pass nil, so it builds on its own; the evaluator commit adds the projection.
- **The evaluator test double is its own type** (`candidateReadHookStore` in `internal/alert/fanout_payload_test.go`) rather than a reuse of `renamingStore`, whose name and comment describe a late-binding rename.

## Gotchas discovered

- The page reopen violated the new CHECK with SQLSTATE 23514 once `RecordAlertEvent` stored payloads, as the plan predicted. `TestPageWriters_ReopenClearsLeftoverPayload` shows it for both page writers.
- `sqlc generate` rewrote every generated file with LF endings. Only `alert_rules.sql.go` had real changes; the rest were restored with one pathspec.

## Quality checks

- **Red runs:**
  - The new store tests first failed to compile against the old signature.
  - After the signature change, `StoresPayload`, `SuspendedStoresNoPayload`, `ReopenReplacesLeftoverPayload` and `ResolveAlertEvent_LeavesPayload` failed with "fanout_payload is null".
  - With `RecordAlertEvent` storing payloads, `PageWriters_ReopenClearsLeftoverPayload` failed in both subtests on SQLSTATE 23514.
  - The three evaluator tests failed with "fanout_payload ... is null".
  - The two page-writer characterization tests passed before and after.
- **Mutation check:** rebuilding the payload from a fresh `cves` read in `recordMatches` made `TestEvaluate_EventStoresCandidateSnapshot` fail (stored CVSS v3 8.8, want 9.8).
- **Characterization:** `TestEvaluate_SkipsCVERenamedAfterCandidateRead`, `TestDryRunLookback_SeededCorpus` and `TestDryRunLookback_CandidateCap` passed.
- **Tests:** `go test ./internal/store ./internal/alert ./internal/api ./migrations -count=1 -timeout=600s` passed: store 96 s (670 top-level tests), alert 247 s (127), api 144 s (1222), migrations 16 s (16).
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
