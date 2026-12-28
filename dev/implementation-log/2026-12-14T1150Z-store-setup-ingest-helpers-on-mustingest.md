# Store setup ingest helpers on TestDB.MustIngest

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, the merge part of U-store-3 as the orchestrator decided it. Plan: `dev/plans/2026-12-14-store-setup-ingest-helpers-mustingest-plan.md`. Commit `e719db4f` on branch `claude/store-ingest-helpers-mustingest`.

## What was built

- `ingestPatch` and `ingestBareCVE` keep their signatures and call `TestDB.MustIngest` with the same context and source.
- `ingestFixStatusPatch(t, tdb, patch, source)`, which took the patch and source in `MustIngest`'s order (with the store as an argument and `context.Background()` inside) and had only unheld callers, is deleted; its 10 calls use `MustIngest`.
- `internal/merge` keeps its own `mustIngest`: there the ingest is the behaviour under test, and `MustIngest` would label a failure "setup". The finding was duplicated copies across packages, and `internal/merge` has had one copy since PR #388.

No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, every test in the seven files that call the helpers (78 tests, 86 cases), by name.

- Case set: `diff-cases` SAME (`20261214T114557Z-store-ingh-before`, `20261214T114651Z-store-ingh-after`).
- Break test: the `cve_sources` upsert names a missing column (`internal/store/generated/cves.sql.go:1217`); a caller of each helper fails at setup (`check_test.go:504`, `cve_fix_first_seen_test.go:56`, `fix_status_test.go:87`: "setup: Ingest(...): merge: upsert cve_sources: ERROR: ..."). Restored with `git checkout --`.
- `--race --count 3`: PASS (`20261214T114811Z-store-ingh-race3`).
- Astra review (turn 19): no correctness findings; one wording correction applied.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
