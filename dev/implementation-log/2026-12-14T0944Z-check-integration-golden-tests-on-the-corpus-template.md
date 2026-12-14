# Check-integration golden tests on the corpus template

## What was built

| Item | Description |
|---|---|
| `newSecurityFixtureOn(t, db)` (`internal/api/openapi_security_test.go`) | Builds the security fixture (enterprise org, raised rate limit, owner, role keys, site admin, server) over a database the caller passes. `newSecurityFixture(t)` calls it with a new `NewTestDB`, so every other caller is unchanged. Only lines 45-55 of the file change, inside the limit agreed with the agent-access session (nothing from line 160 down, where its PR #386 edits). |
| `TestCheckIntegration_GoldenCorpus` | `newSecurityFixtureOn(t, testutil.NewCorpusDB(t))`, then `setCheckCursors(t, f, "ghsa", "osv", "nvd")`. That is what `newCompleteCheckFixture` does, which stays for its other callers. It no longer calls `SeedCorpus`. |
| `TestCheckIntegration_GoldenCorpusNoCursors` | `newSecurityFixtureOn(t, testutil.NewCorpusDB(t))`; no `SeedCorpus`. A clone has no feed cursors, the same as a direct seed. |
| `check_integration_test.go` ABOUTME | Names the corpus source as a `NewCorpusDB` clone. |

## Key decisions

- The golden-corpus test writes KEV and EPSS data and feed timestamps into its clone. The clone is private to the test (`internal/testutil/corpus.go:44-56`; privacy test `corpus_test.go:303-379`). Its freshness assertions use the timestamps it writes, not the seed's.

## Quality checks

- **Selection** (frozen on the Phase 3 commit): the 24 tests that reach `newSecurityFixture` or `newCompleteCheckFixture`, the three NVD golden tests and `TestRoleRecompute_SingleGroup`: 28 names.

| Run | Result | Golden tests | Control | Package |
|---|---|---|---|---|
| `api-u1-p4-before` (Phase 3 tree, 09:39Z) | PASS, 120 cases (1 skip, already there at base) | 19.10 / 18.76 s (two direct seeds) | 2.50 s | 27.00 s |
| `api-u1-p4-after` (09:40Z) | PASS, 120 cases; `diff-cases` SAME | 16.00 / 15.62 s (one shared template seed) | 1.00 s | 23.16 s |

- **Race** (`api-u1-p4-race3`, the two golden tests, `--count 3 --race`): 18 cases × 3, no `DATA RACE`. Per iteration: 21.41 / 0.62 / 0.63 s and 21.04 / 0.22 / 0.22 s.
- **Combined** (`api-u1-combined-after`, 09:44Z, against `api-u1-before` at the base, 09:29Z, same eight names): `diff-cases` SAME. Package 32.48 s → 21.20 s. At the base, one corpus test ran serially and the four ran four direct seeds; on this tree all run in parallel with two seeds (the template's, and the fix-status test's direct seed). The control took 0.14 s at the base and 5.54 s here. It was parallel in both. At the base the serial NVD test started the shared PostgreSQL cluster before the parallel phase began; here that start falls inside the parallel phase, and the control waits on it.
- **Breaks**, each undone with the Edit tool and checked with `git diff`:
  - `api-u1-break-check-empty`: `NewTestDB` in both tests → both FAIL. The golden-corpus test fails on missing corpus data (`check_integration_test.go:252,253,266,269,276`, for example "advisory CVE-2026-111497 not listed"). The no-cursors test fails on the Phase 3 assertion (`:504`).
  - `api-u1-break-nocursors-nvd`: `setCheckCursors(t, f, "nvd")` on the no-cursors clone → FAIL: `:495 status "not_affected" … want "cannot_evaluate", "data_incomplete"`, `:497 data_complete = true`, `:500 feeds … Complete:true`.
- `go vet` and `golangci-lint` on `./internal/api/...`: 0 issues.
