# KEV due-date correction re-checked by the batch evaluator

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`). The reviewer noted that
`TestIngest_KEVDateCorrectionRechecksWithoutMaterialChange` in `internal/merge` checks the stored
hashes and stamp after a due-date correction but never observes an alert rule being re-checked.

## What changed

`internal/alert/kev_fields_test.go`, `TestKEVFields_DueDateCorrectionRechecksThroughBatch`, uses the
re-check fixture from `match_inputs_recheck_test.go` (application-role evaluator with a recording
dispatcher) and follows `TestRecheck_BatchEvaluatesSkippedRealtime`:

1. Merges the golden KEV record for CVE-2021-44228 (due 2021-12-24) through `merge.Ingest`.
2. Activates rule A `kev_due_date gte 2022-01-01T00:00:00Z` (no match) and rule B
   `in_cisa_kev eq true` (match). The first `EvaluateBatch` gives B one event and one notification,
   A none, and leaves a non-zero batch cursor; `ageCorpus` then moves the change dates out of the
   2-minute rescan window (`cursorRescanWindow`).
3. Merges the same record with the due date corrected to 2022-01-07, without the realtime run the
   ingest handler would do. Asserts only `match_inputs_hash` moved and `date_modified_canonical` is
   outside the rescan window, so only `date_match_inputs_changed` can bring the CVE into the run.
4. The second `EvaluateBatch` gives A exactly one event at the unchanged `material_hash` and one
   notification; B still has one event and one notification.

## Tests

The test covers existing behaviour and passed on first run. Break-test: with
`getCVEsModifiedSince` scanning `date_modified_canonical` only (the `date_match_inputs_changed`
scan removed), rule A gets no event and the test fails; `internal/alert/evaluator.go` was restored
with `git checkout`.

## Quality checks

- `go test ./internal/alert/ -count=1 -run TestKEVFields` passes (3 tests).
- `golangci-lint run --allow-parallel-runners ./internal/alert/...` is clean.
