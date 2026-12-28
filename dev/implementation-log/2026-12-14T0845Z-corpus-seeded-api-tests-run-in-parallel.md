# Corpus-seeded API tests run in parallel

## What was built

| Item | Description |
|---|---|
| `TestCheckIntegration_GoldenCorpus`, `TestCheckIntegration_GoldenCorpusNoCursors` (`internal/api/check_integration_test.go`) | Call `t.Parallel()`. |
| `TestGetCVEFixStatus_SeededCorpus` (`internal/api/cves_fix_status_test.go`) | Calls `t.Parallel()`. |
| Comments | The three sentences that said `SeedCorpus` sets an environment variable, so the test cannot run in parallel, are removed: `SeedCorpus` no longer calls `t.Setenv` (PR #353). The sentence on the golden-corpus subtests sharing one server, and so running one after another, is kept. |

## Key decisions

- Each test builds its own database (`newSecurityFixture`, `testutil.NewTestDB`) and touches no process-wide state. The package-level `checkCursors` map is only read. The one `CaptureDefaultLog` in these files is in a different test (`TestLogUnreadableFixStatusSources`).
- `TestGetCVEFixStatus_SeededCorpus` checks that `fixed_at` is not more than an hour before the test's start. `fixed_at` is set while the corpus is seeded, which is after `t.Parallel()` releases the test, so a delay in scheduling does not affect it.
- `cves_test.go` has corpus-seeded tests too. It is held by the REST contract follow-ups PR and is left out.
- No break test: the change only adds `t.Parallel()`.

## Quality checks

- **Before** (`api-corpus-before`, base `8d0ed8bb`): PASS, 24 cases, package 52.24 s, no top-level `pause` (all three serial).
- **After** (`api-corpus-after`): PASS, 24 cases, package 27.72 s, three top-level `pause` events; `diff-cases`: SAME.
- **Race** (`api-corpus-race3`, `--count 3 --race`): PASS; 72 terminal passes in the raw log (24 cases × 3), each top-level test 3 times; no `DATA RACE`.
- `golangci-lint` on `./internal/api/...`: 0 issues.
