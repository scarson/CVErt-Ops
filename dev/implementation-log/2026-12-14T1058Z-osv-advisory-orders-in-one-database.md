# OSV advisory orders in one database

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, SD-33 (what is left of U-merge-2). Plan: `dev/plans/2026-12-14-merge-osv-permutations-one-db-plan.md`. Commit `00b2e24c` on branch `claude/merge-osv-permutations-one-db`.

## What was built

`TestIngest_OSVAdvisoriesAllSurviveInAnyOrder` (`internal/merge/range_data_integration_test.go`) used a new database for each of six processing orders of three OSV advisories about one CVE. The orders now share one database, each as a named subtest (`ghsa_pysec_bare` and so on) with its own CVE ID and advisory IDs: merge moves an advisory ID that is already bound to another CVE, so shared IDs would let the orders interfere. Neither ID is a `material_hash` input, so the six hashes are still compared. The assertions are unchanged. No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, with `TestIngest_KeepsOneRangePerBranch` as a database-only control in each of the four timing runs.

| Run | The test | Control | Test minus control |
|---|---:|---:|---:|
| before | 4.74 s | 4.11 s | 0.63 s |
| after | 4.80 s | 4.66 s | 0.14 s |
| before | 5.32 s | 4.60 s | 0.72 s |
| after | 12.42 s | 12.19 s | 0.23 s |

Both tests include the binary's container start, which dominates; the five databases saved are about 0.5 s of the test's own time.

- Case set: the six orders, which were rows of a loop without names, are now named subtests: `diff-cases` added 6, removed 0, status changed 0.
- Break test, on both the original (worktree at `origin/dev`) and the new test: `canonicalize` adds the first four characters of the most recently ingested source's ID to the hash's status field (`internal/merge/pipeline.go:187`), so the hash depends on which advisory arrived last. Both fail with "material_hash varied with processing order" and the same hashes (`*sd33-break4-*`). Restored with `git checkout --`.
- `--race --count 3`: PASS (`20261214T105815Z-sd33-race3`).
- Astra review (turn 16), plan and diff together: no code findings; two record corrections applied.
- `golangci-lint run --allow-parallel-runners ./internal/merge/...`: 0 issues.

## Gotchas

- Removing the range sort in `ComputeMaterialHash`, even with the source read ordered by `ingested_at`, does not make the hash order-dependent: the sorted source read, `collapseSources`, which sorts by source name and ID, and `unionPackages`, which sorts the resulting ranges (`internal/merge/sources.go:31-41,174-205`), each remove the order too. A break test for order dependence has to inject the order after those layers.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
