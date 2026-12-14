# Run the SeedCorpus and GoldenPatch callers in parallel

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data. Commit `30d97d97` on branch `claude/corpus-callers-parallel`.

## What was built

- `t.Parallel()` in three `internal/store` tests that call `testutil.SeedCorpus`: `TestReadCheckCandidates_EnrichmentFromCorpus`, `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` (`check_test.go`) and `TestExecuteDSLQuery_EmptySeverityLists` (`dsl_executor_test.go`). Their doc comments said "Not parallel: SeedCorpus sets environment variables", which stopped being true when PR #353 removed `t.Setenv` from `internal/testutil`; those sentences are removed.
- `t.Parallel()` in fourteen `internal/merge` tests: `TestMaterialHash_GoldenCorpusMatchesPins`, `TestSeedCorpus_StoresOnlyCanonicalEcosystems`, and all twelve tests in `version_ranges_integration_test.go`. Six of the twelve call the NVD `GoldenPatch`. The other six call neither helper and had no blocker; they are in the same file, so they are included.

- `TestIngest_TakesSourceLockBeforeCVELock` (`late_binding_integration_test.go`, already parallel) counted advisory locks in `pg_locks` across the whole server. Every test database of the package shares one server, so a parallel test taking a lock with the same key would change its count. The query now also filters on the current database, as `waitForAdvisoryWaiters` in `reindex_integration_test.go` does. Found in the Astra review (turn 6). The test waits until the merge is a waiter on the source key before it asserts, so a filter that matched nothing would make it time out; it passed three times under `-race` (`20261214T084254Z-merge-sourcelock-scoped`).

No production code changed.

## Decisions

- `TestMaterialHash_GoldenCorpusMatchesPins` writes its pins file only when `UPDATE_GOLDEN_HASHES=1` is set by hand, and the package variable `goldenHashPinsPath` is read-only, so the test is safe in parallel.
- Left serial: `TestIngest_LongPackageNameIsLeftOut` (uses `CaptureDefaultLog`, which replaces the process-wide logger), `TestResolve_PrioritySlicesNotCorrupted`, `rls_session_test.go` (uses `t.Setenv`) and `timeout_test.go` (part of a later store unit).

## Evidence

All runs through `test-targeted go` with the named tests, logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`.

| Run | Package elapsed | Log |
|---|---:|---|
| store before (origin/dev) | 61.86 s | `20261214T083321Z-store-parallel-before-paired` |
| store after | 23.32 s | `20261214T083433Z-store-parallel-after-paired` |
| store after | 21.29 s | `20261214T083637Z-store-parallel-after-r3` |
| store before (origin/dev) | 47.20 s | `20261214T083701Z-store-parallel-before-r3` |
| merge before (origin/dev) | 41.56 s | `20261214T083514Z-merge-parallel-before-r2` |
| merge after | 24.83 s | `20261214T083605Z-merge-parallel-after-r2` |

The before runs used a temporary worktree at origin/dev, run alternately with the branch.

- Case set: `diff-cases` SAME (merge 22 cases, store 3; no case removed, added or changed status).
- `--race --count 3`: PASS for both packages (`20261214T083034Z-merge-parallel-race3`, `20261214T083054Z-store-parallel-race3`).
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/merge/...`: 0 issues.

## Gotchas

- A first pair, taken while another session's full suite had about twenty Postgres containers running, showed almost no gain (store 49.99 s before, 48.30 s after; merge 41.96 s, 36.83 s). The log timestamps show that the three seeds did run concurrently, but each seeding phase took about three times as long, so total throughput did not change. The host was CPU-bound, not the tests. Alternate before and after runs; do not compare two runs taken under different load.
- `test-targeted` DB slots are host-wide (two by default), so a run started next to another may still wait: in the paired store runs, another session held the second slot and the after run waited 72 s for it.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
