# cves corpus and NVD golden tests run in parallel

## What was built

| Item | Description |
|---|---|
| `internal/api/cves_test.go` | `TestGetCVE_ReturnsCPEMatchRanges`, `TestGetCVE_CPEMatchesSkipNotVulnerablePlatform`, `TestGetCVE_ReturnsCNAAffectedBeforeNVDAnalysis` and `TestCVEs_KEVFieldsOnSeededCorpus` call `t.Parallel()`. The comment saying the KEV test cannot run in parallel because `SeedCorpus` sets an environment variable is removed: it no longer does (PR #353). |

Each test builds its own database and server (`newCVETestServer`). None calls `t.Setenv`, `t.Chdir` or `CaptureDefaultLog`, or writes a package variable or registry (the grep's only hits are `newRegisterServer` and `doRegister`).

## Quality checks

Names: the four tests, the database-only control `TestRoleRecompute_SingleGroup`, and the three other corpus tests (already parallel).

| Run | Result | Top-level `pause` | Package elapsed |
|---|---|---|---|
| `api-u1-before` (base `d386d477`, 09:29Z) | PASS, 37 cases | 4 | 32.48 s |
| `api-u1-p1-after` (09:30Z) | PASS, 37 cases; `diff-cases` SAME | 8 | 24.15 s |

`go vet ./internal/api/`: clean.
