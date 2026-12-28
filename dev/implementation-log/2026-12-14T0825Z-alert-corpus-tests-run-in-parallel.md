# Alert corpus tests run in parallel

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-alert-corpus-parallel`
> **Context:** test-suite audit, alert-notify area. Follows `2026-12-14T0753Z-seedcorpus-and-goldenpatch-run-in-parallel-tests.md`, which removed the `t.Setenv` that made every `SeedCorpus` and NVD `GoldenPatch` caller serial.

## What was built

| Test | File | Change |
|---|---|---|
| `TestDryRunLookback_SeededCorpus` | `internal/alert/dryrun_lookback_test.go` | `t.Parallel()` |
| `TestKEVFields_SeededCorpus` | `internal/alert/kev_fields_test.go` | `t.Parallel()` |
| `TestProductMatch_CandidateFormEqualsRangeForm` | `internal/alert/product_candidate_form_test.go` | `t.Parallel()` |
| `TestProductMatch_SeededCorpus`, `TestProductMatch_SameAnswerOnEveryPath`, `TestProductMatch_AcceptanceCNAThenNVD` | `internal/alert/product_match_test.go` | `t.Parallel()` |
| `TestEvaluatorRealtime_CPEWatchlistMatchesRunningOnPlatforms` | `internal/alert/watchlist_cpe_test.go` | `t.Parallel()` on the test and on each subtest (each subtest has its own `NewTestDB`) |

The six comments "Not parallel: the NVD golden fixtures set an environment variable" were false once `SeedCorpus` stopped calling `t.Setenv`, and are replaced by the call.

## Key implementation decisions

- **Only files the fan-out work does not hold.** `watchlist_cve_test.go` also calls `SeedCorpus` and stays serial until that work lands.
- **Checked before the change:** no `Setenv`, `Chdir`, `CaptureDefaultLog`, `slog.SetDefault` or metrics registry use in the five files, and none in `SeedCorpus` or `GoldenPatch`. Each test has its own database clone.
- **No break test.** Adding `t.Parallel()` changes no assertion; the evidence is the unchanged case set and the race run.

## Quality checks

- **Tests:** the seven tests through `test-targeted`: before PASS, package elapsed 90.08 s (`20261214T081928Z-alert-corpus-par-before.jsonl`); after PASS, 24.73 s (`20261214T082303Z-alert-corpus-par-after.jsonl`). `diff-cases`: 38 cases, none removed, added or changed.
- **Race:** `--race --count 3` on the seven tests: PASS (`20261214T082417Z-alert-corpus-par-race3.jsonl`).
- **golangci-lint** `--allow-parallel-runners ./internal/alert/...`: 0 issues.
