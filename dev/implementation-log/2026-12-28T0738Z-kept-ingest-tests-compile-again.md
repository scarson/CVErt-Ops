# Kept-ingest measurement tests compile again, and CI compiles them

`internal/alert/kept_ingest_measure_test.go` did not compile with its `keptingest` build tag. Commit `5e8b733c` (judge a match again in the transaction that writes its event) removed `cveExists` from the evaluator, and `m8Estimate`, the read-only estimate of an activation scan's cost, still called it. No default build, lint or CI run includes the file.

## What changed

- **The per-match read is gone from `m8Estimate`.** An activation scan reads nothing per match: `recordMatches` writes each page's events in one statement (`RecordActivationAlertEvents`), and the activation baseline is not judged again when it is written.
- **`m8Estimate` calls `matchCandidates`, not `queryCandidates`.** That is the read `evaluateRule` does: it also selects the delivery payload's columns and applies the rule's PostFilters. Its comment now names what the estimate leaves out: the event writes, and the evaluation of the CVEs that changed during the scan (`evaluateChangedCVEs`).
- **CI:** the `Test: Other` job runs `go vet -tags keptingest ./...` after `go vet ./...`. It compiles the tagged files and runs nothing. It covers every package, so a tagged file added elsewhere is included.

No production code changed.

## Checks

- With the unfixed file, `go vet ./...` passes and `go vet -tags keptingest ./...` exits 1 with `e.cveExists undefined`. With the fix, both pass.
- `golangci-lint run ./internal/alert/...` reports no issues, with and without `--build-tags keptingest`.

## Not done

- The `keptingest` tests were not run: they need the kept full-ingest database. No M8 estimate has been measured with this read, so earlier estimates in `dev/plans/2026-11-13-product-match-rules-measurements.md` are not directly comparable with a new one.
- The statement measurements (realtime and batch rows) still build their queries with `candidateQuery`, which selects `queryCandidates`' columns. A live evaluation also selects the delivery payload's columns (`evaluationColumns`).
