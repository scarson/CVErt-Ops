# Inventory: where database setup time goes

Area `infra`, test-suite audit of 2026-12-14. Audited commit: `origin/dev` at `36c52358`. Code: `internal/testutil/postgres.go`. Baseline: the orchestrator's `go test -json` logs under `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\baseline\`, one package at a time, no `-race`, Windows host with Docker Desktop shared by other sessions. Per-test figures below come from `test-timing-report --kind go --out <dir> <baseline>/*.jsonl` (the toolsmith catalog tool), read from each package's `tests.tsv` (columns: duration, start, end, paused seconds).

## 1. The parts

Once per test binary, inside the first `NewTestDB` call (`clusterOnce`, `postgres.go:125`), so the first test to ask pays it and every parallel test that asks at the same time waits on it:

1. **Owner labels and orphan sweep** (`OwnerOption`, `owner.go:52`): process start time lookup, one `ContainerList` call, removals. It runs on the binary's first `OwnerOption` call from any path that starts a container (`NewTestSMTP` too, `smtp.go:27`), which is usually but not always this one.
2. **Container start** (`tcpostgres.Run`, `postgres.go:197`): image `postgres:18-alpine`, `BasicWaitStrategies` (the module's log line wait and port wait).
3. **Role creation and template migration** (`migrateTemplate`, `postgres.go:262`): one `DO` block, then `migrate.Up` over every migration in `migrations/` into `cvert_ops_template` with the simple protocol.
4. **Maintenance connection** (`postgres.go:250-255`): `stdlib.OpenDB` on the `postgres` database; lazy, no connection until first use.

Per `NewTestDB` call (`postgres.go:118-187`), 1,797 static call sites (`grep -rcE 'NewTestDB\(' --include='*_test.go' ... \| awk -F: '{t+=$2} END{print t}'`; loops and shared fixture constructors make the run-time count different):

5. `CREATE DATABASE test_<hex> TEMPLATE cvert_ops_template` on the maintenance connection (`postgres.go:135`). PostgreSQL 15 and later default to `STRATEGY = WAL_LOG`, which copies the template block by block through WAL; `FILE_COPY` copies files and forces two checkpoints.
6. Two `pgxpool.NewWithConfig` calls (`postgres.go:158,172`). With the default `MinConns` of 0 a pool opens no connection when created; the first query of each pool opens one backend.
7. Test body.
8. Cleanups, last in first out: app pool close, superuser pool close, then `DROP DATABASE IF EXISTS ... WITH (FORCE)` (`postgres.go:141-146`). The drop runs in the test's own goroutine, so it is part of the test's measured duration.

Server settings (`postgres.go:209-213`): `max_connections=1000`, `synchronous_commit=off`, `full_page_writes=off`; the module sets `fsync=off`.

## 2. What the baseline shows

**Container start plus template migration, per binary.** In a package whose DB tests run in parallel, the first DB tests all wait for `clusterOnce`, so the first DB test to finish ends shortly after the template is ready. Earliest end among leaf tests of at least 0.8 s (`awk -F'\t' 'NR>1 && $4=="leaf" && $6>=0.8 {...min end...}' tests.tsv`):

| Package | First long leaf test ends (s) | Test | Note |
|---|---|---|---|
| `internal/feed/epss` | 4.26 | `TestApply_ConstraintViolation_FailsRun` | |
| `internal/ingest` | 4.28 | `TestEPSSHandler_Success` | |
| `internal/secure` | 4.63 | `TestSecurityEventWriter_WritesEvent` | |
| `internal/retention` | 4.86 | `TestRunnerRun_ReturnsCancelledContextError` | |
| `internal/doctor` | 5.00 | `TestSMTPCheck_Unreachable_Fail` | not a DB test (`internal/doctor/doctor_test.go:128-138`); says nothing about the container |
| `internal/api` | 5.27 (idle gap from 0.065 s to 5.34 s) | first DB tests | from `summary.md`, "Idle gaps" |
| `internal/audit` | 6.54 | `TestWriter_DeniedAction` | |
| `internal/alert` | 11.72 | `TestEvaluateActivation_WritesEachPageOnce` (serial, first DB test) | includes the test's own work |
| `cmd/cvert-ops` | 19.82 | `TestRunMigrate_RunsWithoutEncryptionKey` | runs migrations again itself |

These are whole-test durations, so they bound container start plus migration from above only for the tests that do little else. A working hypothesis: about 4.2 to 5.3 s per binary on a quiet host. The logs cannot give an upper bound: testcontainers' own lines show more than one wait (in `internal/alert`, about 7 s between "Container is ready" lines for the container and for PostgreSQL, before migration started; `baseline/internal-alert.jsonl`, the `Container is ready` outputs of `TestEvaluateActivation_WritesEachPageOnce`). Sixteen binaries call `NewTestDB` (`grep -rlE 'NewTestDB\(' --include='*_test.go' ... \| xargs -n1 dirname \| sort -u \| wc -l`); at 4 to 5 s each that would be 70 to 85 s summed per full run, an extrapolation, and `go test ./...` overlaps packages, so the wall-clock share is smaller. The split between container start and migration is not visible in the logs (finding INFRA-3); the measurement below gives it.

**Per-test lifecycle.** Serial DB tests in `internal/alert` right after the first one took 0.35 s (`TestEvaluateActivation_SkipsCVERenamedAfterCandidateRead`) and 0.15 s (`TestEvaluateActivation_PageWriteFailureFailsActivation`), test work included. The 2026-11-03 log entry estimated the clone at about 100 ms. Parallel DB tests run tens at a time (peak 27 in flight in `internal/api`, 25 in `internal/store`), so the clone cost overlaps; its share of wall-clock cannot be read from the logs.

## 3. Candidate changes, before measurement

None of these is proposed for implementation until the measurement shows which part is large.

| Part | Candidate | Expected effect | Risk |
|---|---|---|---|
| 5 (clone) | Compare `STRATEGY WAL_LOG` (default) with `FILE_COPY` | `FILE_COPY` checkpoints twice per clone, which with tens of parallel clones probably costs more; measure, do not assume | none to measure |
| 6 (pools) | Parse the pgx configuration once and `Copy()` it for the app role | a parse per call saved; small | none |
| 8 (drop) | Keep `WITH (FORCE)` | it ends leaked connections; PostgreSQL requests a checkpoint on every `DROP DATABASE` with or without it | — |
| 8 (drop) | Drop asynchronously, waiting for the dropper in `Run` | rejected: `TestNewTestDB_DropsDatabaseAtCleanup` (`postgres_test.go:68-89`) checks that the database is gone as soon as its test ends, a guarantee the asynchronous drop would remove | — |
| 6 (pools) | Create the app-role pool lazily, on first `AppStore` use | `pgxpool` creation is already cheap (no connection with `MinConns` 0); expected saving small | changes `TestDB` from a struct with a field to an accessor; `.AppStore` is read at 220 places in test code (`grep -rn '\.AppStore' --include='*_test.go'`, 222 matches minus two comments in `internal/store/rls_test.go:42-43`), so not worth it unless measured large |
| 2 (start) | Data directory on `tmpfs` | less I/O in the Docker Desktop VM; with `fsync=off` most writes already stay in page cache | low; memory use per container. The PostgreSQL 18 image keeps its data under `/var/lib/postgresql/18/docker` and expects the mount at `/var/lib/postgresql`, not the older `/var/lib/postgresql/data`; an experiment checks `SHOW data_directory` |
| 3 (migrate) | Template image or a cached template | skips migration per binary | high: a stale image would test the wrong schema; not recommended |
| server | `autovacuum=off` | hypothesis: hundreds of short-lived databases each get autovacuum attention; unmeasured | low for tests; plans can differ from production, which matters to the alert tests that check planner settings |

## 4. Measurement plan

Temporary, uncommitted instrumentation in this worktree, gated by an environment variable (`CVERT_TESTDB_TIMING=1`), that writes one line per phase to stderr: owner sweep, container start, role plus migration, and per `NewTestDB` call the clone, each pool's creation and first connection, the drop; and per `SeedCorpus` call each feed's fetch, each feed's ingest, and the EPSS apply. Runs through the campaign runner with `--db yes`, after the orchestrator announces that the baseline is complete, at most six invocations:

1. `internal/testutil`: `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup` (one start, four clones, two of them parallel).
2. `internal/store`: about five cheap parallel tests (chosen from the store baseline's fastest DB tests) for clone and drop under concurrency.
3. `internal/testutil`: `TestSeedCorpus`, for the split of a seed into fetch and ingest per feed (the baseline log already gives fetch plus ingest per feed, `inventory-seedcorpus.md` section 2), plus the seeded database's size (`pg_database_size`) and one clone and drop from it, which is what the corpus template would cost per caller.
4. Run 2 again with `STRATEGY FILE_COPY` set by the same environment variable.
5. `internal/alert`: one corpus test, `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded`, to see why the same seed is up to twice as slow per feed there as in `internal/store`.
6. Reserve, for a repeat of whichever run another session's load disturbed.

Each result is reported with what else the host was running (Docker containers listed by the runner's log, other campaign runs holding a slot). The instrumentation is removed with `git checkout -- internal/testutil` before any commit.

### Results (2026-12-14, 07:28 to 07:31 UTC)

Five runs through `test-targeted go --db yes --env CVERT_TESTDB_TIMING=1` (the sixth was not needed), all PASS, logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\infra\20261214T07*-infra-measure-*.jsonl`. The instrumentation printed one `TIMING <phase> <seconds>` line per phase; it was removed with `git checkout -- internal/testutil` afterwards and never committed. Other load on the host: the other campaign sessions' runs (the runner's two DB slots), and two `postgres:18-alpine` and two `testcontainers/ryuk` containers from other sessions during runs 4 and 5 (`docker ps`). Each figure below is from one run, so it is one sample of a noisy host.

| Run | Tests | What it measured |
|---|---|---|
| 1 | `internal/testutil`: `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup`, `TestSeedCorpus`, and a temporary test that seeded a database, closed its connections and cloned it and the migrated template five times each under both strategies | per-binary phases, serial clone and drop, corpus size, two seeds by phase |
| 2, 5 | `internal/store`: 12 of the cheapest parallel DB tests (`TestGetSCIMConfigByTokenHash`, `TestCreateSavedSearch_AppStoreRLS`, `TestGetUserByEmail_NotFound`, `TestClaimJob_NoPendingJobs`, `TestInsertAndUpdateAlertRuleRun`, `TestListAlertEvents_Pagination`, `TestUnbindChannelFromRule_NoOp`, `TestBootstrapFirstUserOrg_MultipleUsers`, `TestCountRecentPasswordResetTokens`, `TestListAIQuotaOverrides`, `TestListOrgMembers_AppStoreRLS`, `TestSSOConnection_Delete`), default strategy | clone and drop with 12 clones at once |
| 3, 4 | the same 12, `STRATEGY FILE_COPY` | the same, other strategy; run 4 before run 5 so the order is reversed |

**Per binary** (seconds; "startup excluding migration" is `container_run_total` minus `migrate_template`: `tcpostgres.Run` plus the rest of `prepare`, which is connection-string parsing and opening the lazy maintenance handle, `postgres.go:226-255`):

| Phase | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
|---|---|---|---|---|---|
| owner sweep | 0.06 | 0.04 | 0.04 | 0.03 | 0.03 |
| startup excluding migration | 9.31 | 5.00 | 4.11 | 9.15 | 7.38 |
| role plus template migration | 2.23 | 1.91 | 1.27 | 2.00 | 1.08 |

Container startup dominates in these samples; migration is 1 to 2 s and the sweep is negligible. A cached template image (section 3) would save at most the migration, so it stays rejected. Startup varies two-fold between runs; host load is the likely cause, not a measured one.

**Per `NewTestDB` call** (means, seconds). Run 1 is mixed: of its six calls, two ran serially and four in two parallel tests resumed afterwards.

| Phase | Run 1, mixed | Run 2, `WAL_LOG` | Run 5, `WAL_LOG` | Run 3, `FILE_COPY` | Run 4, `FILE_COPY` |
|---|---|---|---|---|---|
| clone | 0.090 | 0.526 | 0.246 | 0.140 | 0.107 |
| two pools created | 0.004 | 0.003 | 0.004 | 0.002 | 0.006 |
| first connection, superuser | 0.067 (one outlier 0.259) | 0.043 | 0.022 | 0.020 | 0.017 |
| first connection, app role | 0.022 | 0.021 | 0.014 | 0.021 | 0.012 |
| drop | 0.035 | 0.137 | 0.051 | 0.034 | 0.026 |

Runs 2 to 5 are 12 cheap store tests started together. In both orders `FILE_COPY` clones were faster, 3.8 and 2.3 times; clone plus drop was 0.49 s and 0.16 s cheaper per call. Every `WAL_LOG` clone in run 5 finished within 1 ms of the others (0.245 to 0.246 s), so they completed together; that they waited on each other is an inference, with no server-side wait evidence. Serial clones of the migrated template (the temporary test in run 1) took 0.047 s with `WAL_LOG` and 0.071 s with `FILE_COPY`, so the default is better one at a time; the large packages start many tests at once (peak 25 to 27 in flight). Pool creation is negligible. A first connection costs about as much as a warm serial clone, but the measurement forced an app-role connection that many callers never open, so the lazy app pool in section 3 stays rejected. Finding INFRA-29.

**Corpus template** (run 1, serial clones only): a seeded database is 16.9 MB against 11.3 MB for the migrated template (`pg_database_size`). Clone from it: 0.066 s with `WAL_LOG` (0.019 s more than from the migrated template) and 0.074 s with `FILE_COPY` (0.003 s more); drop 0.024 s. No run measured concurrent corpus clones.

**Seed by phase** (run 1, two seeds, seconds; fetch is the adapter over the fixture server, ingest is the `merge.Ingest` loop):

| Feed | Fetch, seed 1 / 2 | Ingest, seed 1 / 2 |
|---|---|---|
| NVD | 0.02 / 0.20 | 2.06 / 6.14 |
| MITRE | 0.02 / 2.38 | 2.18 / 10.82 |
| GHSA | 0.01 / 0.00 | 1.04 / 4.81 |
| OSV | 1.17 / 0.21 | 4.00 / 16.51 |
| KEV | 0.00 / 0.01 | 0.79 / 0.98 |
| MSRC | 3.00 / 3.02 | 0.15 / 0.18 |
| Red Hat | 2.50 / 2.50 | 0.17 / 0.23 |
| EPSS apply | 0.02 / 0.08 | — |
| Total | 17.1 / 48.0 | |

The first seed: 6.7 s of fetching, 5.5 s of it limiter waits (MSRC and Red Hat), and 10.4 s of merging, mostly NVD, MITRE and OSV. The second seed ran right after the first, with nothing else of its binary running, and took 2.8 times as long (fetching 8.3 s, merging 39.6 s). Its MITRE fetch, which reads the fixture, serves it over a local HTTP server and unpacks it through a temporary file (`seedcorpus.go:196-214`, `internal/feed/mitre/adapter.go:199-204`), went from 0.02 to 2.38 s: a broad slowdown consistent with contention on the host, though these measurements cannot name the cause or show that the first seed itself was quiet. The `alert-notify` session saw the same seed take 30 to 36 s right after a 5,002-merge test. A seed's cost is sensitive to load, which is one more reason to seed once per binary.

### Whole-package `STRATEGY FILE_COPY` experiment (INFRA-29, 2026-12-14)

**Result: not adopted.** The orchestrator decided after the two sets below (DECISIONS.md D8). FILE_COPY gained about 14.5% in one package and nothing in the package with the most clones. A change to how every test database is created is not justified by that.

**Method.**
- The whole-package runs used `test-targeted --whole-package`, one at a time, and the orchestrator approved them as an exception.
- Each set of four was interleaved: WAL_LOG, FILE_COPY, FILE_COPY, WAL_LOG.
- An uncommitted switch in `cloneDB` added `STRATEGY FILE_COPY` when the environment variable `CVERT_EXPERIMENT_CLONE_STRATEGY=FILE_COPY` was set, and logged each `CREATE DATABASE`'s duration. It was removed after each set.
- "Package elapsed" is `go test`'s own package time. Wall time adds the build and the runner's slot wait.
- The logs are in the infra run directory (`C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`), under the names given.

`internal/store`, at `origin/dev` `1f3f275b`: 774 cases each, 663 clones each.

| Run | Log | Strategy | Package elapsed | Clone p50 / p90 / max | Clone time summed |
|---|---|---|---|---|---|
| 1 | `20261214T095719Z-infra-u5-1-wal` | WAL_LOG | 30.94 s | 111 / 193 / 577 ms | 82.8 s |
| 2 | `20261214T095800Z-infra-u5-2-filecopy` | FILE_COPY | 25.65 s | 78 / 95 / 128 ms | 53.3 s |
| 3 | `20261214T095838Z-infra-u5-3-filecopy` | FILE_COPY | 27.21 s | 111 / 160 / 271 ms | 78.0 s |
| 4 | `20261214T095907Z-infra-u5-4-wal` | WAL_LOG | 30.91 s | 142 / 237 / 494 ms | 104.7 s |

`internal/api`, at `origin/dev` `833f6ddc`: 2,170 cases pass and 1 skips each, 1,039 clones each.

| Run | Log | Strategy | Package elapsed | Clone p50 / p90 / max | Clone time summed |
|---|---|---|---|---|---|
| 1 | `20261214T101204Z-infra-u5-api-1-wal` | WAL_LOG | 56.77 s | 101 / 178 / 353 ms | 121.4 s |
| 2 | `20261214T101317Z-infra-u5-api-2-filecopy` | FILE_COPY | 56.87 s | 123 / 168 / 354 ms | 134.2 s |
| 3 | `20261214T101427Z-infra-u5-api-3-filecopy` | FILE_COPY | 57.12 s | 133 / 188 / 454 ms | 146.5 s |
| 4 | `20261214T101535Z-infra-u5-api-4-wal` | WAL_LOG | 57.22 s | 122 / 215 / 373 ms | 139.9 s |

**What the numbers show.**
- `internal/store` was faster with FILE_COPY in both pairs, by 3.7 to 5.3 s (mean 30.93 s against 26.43 s). The clone tail was much shorter.
- In `internal/api` the package times were within 0.5 s of each other. The FILE_COPY clone median was slower.
- A serial-heavy `internal/alert` set was planned, and stopped after its first run (WAL_LOG, 268 cases, 135.63 s package wall, `20261214T101757Z-infra-u5-alert-1-wal`), once the api set had settled the decision. No alert comparison exists.

**Astra's review** (Codex collaborator, `codex-collab` session `cvert-testaudit-infra` turn 21, read-only, against the PostgreSQL 18 source) found no correctness blocker. Its points:
- **Settings.** The shared container runs with `fsync`, `synchronous_commit` and `full_page_writes` off (the testcontainers module sets `fsync=off`).
- **Checkpoints.** FILE_COPY forces an immediate checkpoint before the copy and one after it. Concurrent requests can share a checkpoint, and every `DROP DATABASE` already forces one under either strategy.
- **Regression risk.** The checkpoints span the whole cluster, so a package whose writes are staggered between clones could get slower.
- **Templates.** Both templates, including the sealed corpus template, keep their behaviour, and the corpus clone tests should hold unchanged.
- **Failure paths.** These and the owner sweep are unaffected.
- **CI.** On 4-vCPU runners with `-race`, it expected a smaller gain or roughly none, and a serial-heavy package could regress.
- **Storage.** The container's data directory is a Docker volume, not the overlay filesystem, and PostgreSQL 18's FILE_COPY makes real file copies (`file_copy_method = copy`).

The corpus template's one-time creation would have stayed WAL_LOG in any case.

## 5. Handles `NewTestDB` never closes

Found by the Astra collaborator and checked against the source. `NewTestDB` builds two stores with `store.New(pool)` (`postgres.go:182-183`), and `store.New` opens a `*sql.DB` over the pool with `stdlib.OpenDBFromPool` (`internal/store/store.go:47-55`). `Store` has no `Close` method (`grep -n 'func (s \*Store) Close' internal/store/*.go` prints nothing), and `NewTestDB`'s cleanups close only the two pgx pools (`postgres.go:162,176`). `database/sql` starts a connection-opener goroutine for every `sql.OpenDB` and stops it only in `DB.Close` (Go 1.27 `src/database/sql/sql.go`, `OpenDB` and `Close`). So each `NewTestDB` call leaves two `*sql.DB` values and their goroutines alive until the binary exits, one pair per call at run time (the static site counts, 800 in `internal/api` and 649 in `internal/store`, are not run-time counts). No idle connection is held: `stdlib.OpenDBFromPool` sets `SetMaxIdleConns(0)` (pgx v5.9.2, `stdlib/sql.go:240`; the module pins v5.9.2 in `go.mod`), which is why `pool.Close` does not wait on them.

Cost in time: probably small (goroutines are cheap, and the pools are closed), not measured. Correctness: a test that uses `tdb.DB()` after its cleanup gets a handle over a closed pool rather than a closed handle. Fix (INFRA-25): register `Close` of both `*sql.DB` handles after the pool cleanups, so that it runs before them (cleanups run last in first out). Test: keep both stores' `DB()` handles from a subtest's `TestDB`; after the subtest returns, `Ping` on each must fail with `sql: database is closed` (`database/sql`'s `errDBClosed`, not `sql.ErrConnDone`, which belongs to a single `*sql.Conn`). That check is deterministic, unlike a goroutine count in a package that runs tests in parallel.

## 6. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files touched | Risk |
|---|---|---|---|---|---|---|
| INFRA-25 | resource leak | two `*sql.DB` and two goroutines per `NewTestDB` call at run time; time cost not measured | section 5 | close both handles in `NewTestDB`'s cleanup | `internal/testutil/postgres.go`, `postgres_test.go` | low |
| INFRA-3 | performance | measured: container start 4.1 to 9.3 s plus migration 1.1 to 2.2 s per DB binary, 16 binaries | section 4, results | none: the container start is Docker's, and caching the migration would save 1 to 2 s at the risk of testing a stale schema | — | — |
| INFRA-29 | performance | clone plus drop 0.16 to 0.49 s cheaper per `NewTestDB` call with `FILE_COPY` when 12 tests start at once (two runs); 1,797 static call sites; wall-clock effect not measured | section 4, results | an experiment before any change: `STRATEGY FILE_COPY` in `NewTestDB` against the default, in repeated, interleaved whole-package runs of a parallel-heavy package (`internal/store` or `internal/api`) and a serial-heavy one, with the orchestrator's agreement for whole-package runs, comparing the package time after startup. Adopt only if the gain holds across the repeats | `internal/testutil/postgres.go` | low in code (one clause); `FILE_COPY` checkpoints before and after each copy, which can slow other databases on the server; worse when clones are serial (0.071 against 0.047 s). **Measured 2026-12-14 and not adopted:** about 14.5% faster in `internal/store`, no change in `internal/api` (section 4, "Whole-package `STRATEGY FILE_COPY` experiment") |
| INFRA-4 | performance | per test: clone 0.05 to 0.53 s, pools negligible, first connections 0.01 to 0.07 s, drop 0.03 to 0.14 s (section 4, results) | `postgres.go:135-186` | INFRA-29 for the clone; INFRA-25 for the handles; nothing else measured large | `internal/testutil/postgres.go` | low |
