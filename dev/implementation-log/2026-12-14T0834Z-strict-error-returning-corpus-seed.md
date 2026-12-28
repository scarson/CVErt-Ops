# Strict, error-returning corpus seed

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 1 (test-suite audit, infra area, corpus template unit)

## What was built

`internal/testutil/seedcorpus.go` has one seed core, `seedCorpus(ctx, store, feeds, logf) (SeedStats, error)`, which uses no `*testing.T`. `SeedCorpus(t, db)` wraps it with `t.Fatalf`. The corpus template that the next phases add runs the same core inside a `sync.Once`, where `t` cannot be used.

- Every `fetch<Feed>Golden` is `func(projectRoot string) ([]feed.CanonicalPatch, error)`. Its fixture server is closed with `defer`, not `t.Cleanup`.
- `fetchAllPatches` returns the adapter's error and closes an adapter that implements `io.Closer` on every exit. MITRE and OSV hold a downloaded archive, and nothing else released it.
- A feed that yields no patches is an error. Before this change it was a log line and the feed was skipped.
- `applyEPSSGolden(ctx, *sql.DB, projectRoot) (int, error)`:
  - A missing fixture or a nil cursor is now an error. Before, a missing fixture was skipped and a nil cursor only produced `t.Error`.
  - It returns `errNoEPSSScores` when no CVE has a score after the apply.
  - The count includes scores set earlier, so seeding a database twice still succeeds.
- `GoldenPatch` and `GoldenAdvisory` turn a fetch error into `t.Fatalf`.

## Decisions

- One strict path for direct callers and the template. No caller relies on the leniency (plan, Phase 1, with the call sites).
- `seedCorpus` prefixes each feed's error with `feed <name>`. Each fetcher's own message names its fixture, which also serves `GoldenPatch`.

## Tests

New file `internal/testutil/seedcorpus_internal_test.go`:
- `TestFetchAllPatches_ReturnsAdapterErrorAndClosesAdapter` and `_ClosesAdapterAfterLastPage` use a fake adapter that counts its `Close` calls.
- `TestSeedCorpusCore_FailsOnEmptyFeed` and `_ReturnsFetchError` pass a nil store, which is never reached.
- `TestApplyEPSSGolden_FailsWithoutFixture` points the apply at an empty directory.
- `TestApplyEPSSGolden_FailsWhenNothingIsScored` runs on an empty database. The apply returns `errNoEPSSScores` and stages the fixture's 21 rows.

## Quality checks

- Red: BUILD_FAIL (`20261214T082908Z-infra-u3-p1-red.jsonl`).
- Green: 8 cases (`20261214T083243Z-infra-u3-p1-green.jsonl`). These are the six new tests, `TestSeedCorpus` (pinned counts unchanged) and `TestGoldenPatch_NVDInParallelTest`.
- `internal/merge`: 3 cases pass (`20261214T083320Z-infra-u3-p1-merge.jsonl`). These are `TestMaterialHash_GoldenCorpusMatchesPins` (the corpus's hashes are unchanged), `TestSeedCorpus_StoresOnlyCanonicalEcosystems` and `TestIngest_DistroFixRecordsFirstSeen` (`GoldenAdvisory`).
- `golangci-lint run ./internal/testutil/...`: 0 issues, after one capitalized error string was reworded for ST1005.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`.
