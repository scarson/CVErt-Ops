# Dry-run time limit measured on the database clock

Assigned by the orchestrator, on `origin/dev` `ec2e052b`.

## What was built

| Item | Description |
|---|---|
| `internal/api/dry_run_failure_test.go`, `TestDryRun_StatementTimeoutAnswersTimeLimit` | The wait is measured on the database server's clock, the clock the 10 s `statement_timeout` runs on, instead of the test process's. `dbNow` reads `SELECT clock_timestamp()` through `f.db.DB()`, on a pool connection other than the one holding the lock; `clock_timestamp` reads no table, so the lock on `cves` does not hold it up. Each subtest reads it before sending its request and again after the answer, and requires the difference to be at least 10 s. The bound is unchanged, and so are the 503 and problem-type assertions and the log checks. |

## Key decisions

- **Why.** The test compared `time.Since` on Windows with a timer running on the Docker VM's clock, with a margin of about 0.2 % on a good day. Today the VM clock runs fast against Windows, so the whole package failed on this host for a reason that is not a product defect.
- **The readings bracket the request.** The first completes before the request is sent, and the second starts after its answer, so their difference can only be longer than the statement's wait on the same clock, never shorter.

## Quality checks

- **Dev's version, three runs** (`api-dryclock-dev3`, `--count 3`): 2 of 3 runs fail, answering after 9.86-9.88 s on the process clock, with the correct 503 and type; 1 passes.
- **The changed test, three runs** (`api-dryclock-new3`): 3 of 3 pass.
- **Both clocks side by side** (`api-dryclock-clocks`, a temporary `t.Logf`, removed): the database clock measured 10.013 s and 10.018 s while the process clock measured 9.849 s and 9.853 s.
- **Break** (`api-dryclock-break`): `dryRunStatementTimeoutMS` temporarily set to 9500 in `internal/alert/dryrun_tx.go`, restored with `git checkout`, never committed. Result: `dry_run_failure_test.go:184: answered after 9.517419s on the database clock, want at least the 10 s statement timeout`, for both routes.
- **Case set** (the file's three tests plus the control `TestRoleRecompute_SingleGroup`):
  - before, on `ec2e052b` in a detached worktree since removed (`api-dryclock-before`): `STATUS: FAIL`, 10 cases;
  - after (`api-dryclock-after`): `STATUS: PASS`, 10 cases;
  - `diff-cases`: 0 removed, 0 added; 4 status changes, the timeout test and its three subtests, fail → pass.
- **Race** (`api-dryclock-race3`, `--count 3 --race`): 30 passes (3 × 10); no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
