# Keep evaluating a rule after a failed resolve

> **Date:** 2026-12-14
> **Commits:** `36feb43b` on `claude/suspension-at-event-write`
> **Plan:** `dev/plans/2026-12-14-suspension-decided-at-event-write.md` (codex review round 1)

## What was built

| Feature | Files | Description |
|---|---|---|
| A failed resolve does not stop the rule | `internal/alert/evaluator.go` | `evaluateRule` attempts every resolve, collects failures with `errors.Join` and returns them as a `resolveError`. `evaluateRuleInChunks` goes on to later chunks after a `resolveError` and returns all of them at the end; any other error or a partial chunk still stops the rule. The run records an error and the cursor holds, but a later chunk's fire is recorded and fanned out in the same run. |
| Each CVE resolved once per evaluation | `internal/store/queries/alert_rules.sql` | `GetUnresolvedAlertEventCVEs` is `SELECT DISTINCT cve_id`. A CVE with open events at two hashes was resolved twice; the second call could close an event another evaluator reopened after the first and send a second resolution. |
| Activation counts a failed page's matches | `internal/alert/evaluator.go` | `EvaluateActivation` adds `matchCount` before checking the page's error. |
| Eligibility wording | `PLAN.md` §10.3 and §10.4, `internal/store/alert_rule.go`, `internal/alert/evaluator.go`, `alert_rules.sql` | A fire is eligible for fan-out when its ID is not `uuid.Nil` and it is not suppressed; a resolution is reported when the org is not suspended at the resolve and a changed row has `suppress_delivery = false`. |
| Pristine fan-out failure tests | `internal/alert/evaluator_test.go`, `resolution_notification_test.go` | Both use `newLoggedEvaluator` and `assertOneErrorLine` (message, rule ID, CVE ID, error text, no other lines). The alert package run now prints no `level=ERROR` line. |

## Key implementation decisions

- **Chunk size settable from tests** — a two-chunk fixture of more than 5,000 CVEs through the merge pipeline is too heavy. `Evaluator.chunkSize` (set to `candidateCap` in `New`) replaces the constant in `evaluateRuleInChunks`, and `SetChunkSize` joins the existing setters in `export_test.go`. The test runs the real batch path with chunks of two.
- **A distinct error type, not a flag** — `resolveError` lets `evaluateRuleInChunks` tell resolve failures (keep going) from candidate-query or record failures (stop) with `errors.As`.

## Quality checks

- **Red:**
  - `resolution_notification_test.go:418: CVE-2098-8103 in the next chunk: open=0 suppressed=0, want 1 and 0`; `:426: matches_found = 0, want 1`; `:415: CVE-2098-8102 still open: a failed resolve of another CVE stopped its resolution`.
  - `:503: the event reopened after the resolve was closed again by the same evaluation`; `:506: ResolveAlertEvent calls = 2, want 1 for the CVE`; `:509: resolutions = [...two...], want 1`.
  - `activation_page_test.go:172: run candidates_evaluated 1, matches_found 0; want 1 and 1`.
- **Green at 36feb43b:** `go test ./internal/alert -count=1` ok (203.1s), `go test ./internal/store -count=1` ok (63.3s). `go vet ./...` clean; `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/alert/...` 0 issues. Full suite not run.
