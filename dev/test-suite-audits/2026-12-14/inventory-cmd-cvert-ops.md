# Inventory: `cmd/cvert-ops`

Area `alert-notify`. Audited commit `36c52358`. Static analysis plus the baseline log `baseline/cmd-cvert-ops.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`. The package needs `web/dist` to build (copied from the main checkout).

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 13 | `INV --summary --format md cmd/cvert-ops` |
| Top-level tests | 50 | same |
| Test cases including subtests | 85 | `TTR B/cmd-cvert-ops.jsonl` |
| `t.Parallel` at top level | 45; serial 5 | `INV --summary` |
| `t.Setenv` | 21 call sites, in the 4 serial tests below | `INV --summary` |
| `NewTestDB(` | 23 | `INV --summary` |
| `httptest` servers | 1 | `INV --summary` |

### Serial tests and why

| Test | Reason | Baseline s |
|---|---|---|
| `TestRunMigrate_RunsWithoutEncryptionKey` (`auto_migrate_test.go:62`) | `Setenv`: `runMigrate` reads `DATABASE_URL` and the key variables from the environment | 19.82 (holds the container start; see section 2) |
| `TestServeAndWorkerRefuseUndecryptableSentinel` (`encryption_sentinel_test.go:217`) | `Setenv`: serve and worker load their config from the environment | 0.16 |
| `TestRunRotateEncryptionKey_RefusesInvalidKeys` (`rotate_test.go:622`) | `Setenv`, same | 0.00 |
| `TestServeAndWorkerRefuseInvalidConfigBeforeDatabase` (`startup_key_test.go:20`) | `Setenv`, same | 0.01 |
| `TestNewLogger_WritesContextAttributes` (`logger_test.go:18`) | no reason found | 0.00 |

All four `Setenv` tests read the environment because the command under test does (`config.Load` through `caarlos0/env`). Passing a config struct would mean changing how the commands load config, for 0.17 s of serial time: not proposed.

## 2. Time

From `TTR B/cmd-cvert-ops.jsonl`: package elapsed 31.3 s, run window 26.0 s, summed 93.3 s; 20.3 s with one test in flight. The orchestrator's `per-package.tsv` gives 54 s wall for the package's `go test` process.

- **Wall 54 s against elapsed 31.3 s.** The 23 s difference is outside the test binary: compiling and linking the `cmd/cvert-ops` test binary, which pulls in the whole server (every `internal/` package, huma, the embedded SPA in `web/dist`). It was the first package of the baseline run, so the build cache was coldest for it. A test change cannot recover that time; a targeted run of one test pays it too.
- **Elapsed 31.3 s against window 26.0 s.** 5.3 s pass in the binary before the first test starts and after the last ends (process start, `TestMain`, `testutil.Run`, and terminating the container at exit).

- `TestRunMigrate_RunsWithoutEncryptionKey` runs first, alone, for 19.8 s. It is the first `NewTestDB` call, so it holds the Postgres container start and template migration. This was the first package of the baseline run (06:41 UTC); later packages started their container in 4.5-6.5 s, so most of the 19.8 s is probably a cold Docker start, not this package. It cannot be attributed further from the log.
- From 20.3 s the parallel tests run; the slowest are the rotation tests (2-3 s each, real work) and two that end with the window:

| s | Test | Why |
|---|---|---|
| 5.56 | `TestAutoMigrate_InvalidURL_ReturnsError` (`auto_migrate_test.go:16`) | Pings `postgres://invalid:5432/...`: host-name resolution of `invalid` and the connect timeout. Ends at 26.0 s, the end of the window |
| 4.43 | `TestSearchReindexJob_RunsAndRebuildsIndex` | real work |

## 3. Fakes and helpers

No fakes of external systems. The tests call the commands' own functions (`runMigrate`, `autoMigrate`, `rotateEncryptionKey`) against a cloned database.

## 4. Tests that cannot fail

None found.

## 5. Duplicates

None found.

## 6. Output hygiene

19 log lines in the baseline log (`grep '"Action":"output"' B/cmd-cvert-ops.jsonl | grep -cE 'level=(WARN|INFO|ERROR)| (INFO|WARN|ERROR) '`): one `ERROR failed to set GOMEMLIMIT ... cgroups is not supported` at binary start (the blank import of `automemlimit` in `main.go` runs in the test binary too; on Windows it always prints), migration INFO lines from `TestRunMigrate_RunsWithoutEncryptionKey`, and worker start lines from the rotation tests.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-40 | performance | about 1 s of package wall-clock (5.6 s test) | section 2 | Use an address that refuses at once (`127.0.0.1:1`); same error path in `autoMigrate` (ping fails) | `auto_migrate_test.go` | Low |
| AN-41 | output hygiene | 1 ERROR line in every run of this package on a non-Linux host | `main.go:29` blank-imports `github.com/KimMachineGun/automemlimit`; its `init` runs in the test binary before `TestMain` and logs `ERROR failed to set GOMEMLIMIT ... cgroups is not supported on this system` wherever there are no cgroups (Windows, macOS). The library skips the attempt when `AUTOMEMLIMIT=off` or `GOMEMLIMIT` is set (`memlimit/memlimit.go:101,125,131`), but a test cannot set either before `init` runs | No test-side fix inside the package. Options: (a) production: move the import to a file built only on Linux (`//go:build linux`), where the container limit it reads exists; the server then logs nothing on a Windows dev run either; (b) environment: set `AUTOMEMLIMIT=off` for test runs (the runner, CI), which touches no Go code. **Needs a decision (CAMPAIGN.md section 9)** | (a) `cmd/cvert-ops/main.go` plus a new `memlimit_linux.go`; (b) none in Go | (a) low: the import only matters inside Linux containers; (b) none |
| AN-43 | output hygiene | 18 lines | section 6: migration INFO lines and worker start lines from tests that run the commands' code with the default logger | Capture where the code takes a logger; otherwise report only | `auto_migrate_test.go`, `rotate_test.go` | Low |
| AN-42 | placement / parallelism | 0.17 s | `Setenv` tests | None proposed (section 1) | | |

## 8. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-small (shared with the small packages) | AN-40, AN-43 | `cmd/cvert-ops/auto_migrate_test.go`, `rotate_test.go` | No |
| U-cmd-memlimit | AN-41, option (a) only | `cmd/cvert-ops/main.go`, new `cmd/cvert-ops/memlimit_linux.go` | No. Production change: a decision first |
