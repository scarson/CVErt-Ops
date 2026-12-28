# Inventory: `internal/ingest`

Area `store-data`. Audited commit `origin/dev` at `36c52358`. Commands run from the repository root. Finding IDs use the area prefix `SD`, numbered across the area's inventory files.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 8 (7 with tests, plus `main_test.go`) | `ls internal/ingest/*_test.go` |
| Top-level tests | 51 (52 `func Test` including `TestMain`) | `baseline/go-test-list.txt`; `grep -hcE '^func Test' internal/ingest/*_test.go \| awk '{s+=$1}END{print s}'` |
| Test cases including subtests | 61 (57 leaf, 4 parents) | baseline log |
| `NewTestDB(` | 28: `handler_test.go` 13, `epss_test.go` 7, `handler_deadline_test.go` 6, `handler_archive_test.go` 1, `handler_integration_test.go` 1 | `grep -c 'NewTestDB(' internal/ingest/*_test.go` |
| `t.Parallel()` calls | 4 (`feeds_test.go:8`, `handler_integration_test.go:36`, `scheduler_test.go:175,192`; a fifth match is the comment at `handler_test.go:373`) | `grep -n 't.Parallel' internal/ingest/*_test.go` |
| Serial top-level tests | 47 of 51 | the `awk` per-function command in `inventory-internal-store.md` section 1.1 |
| Log capture | local `captureLogs` (`handler_test.go:372-381`): `slog.SetDefault` to a buffer, restored in cleanup, with a comment that callers must not be parallel. 13 call sites (`epss_test.go:123,213,240`, `handler_archive_test.go:115`, `handler_deadline_test.go:137,168,345`, `handler_test.go:386,420,786,813,899,919`). | `grep -n 'captureLogs(' internal/ingest/*_test.go` |
| `time.Sleep`, extra containers | 0, 0 | |
| `httptest` | 1 (`handler_archive_test.go`, OSV archive) | |
| Assertion style | stdlib only | |

### 1.1 Why the package is serial

| Group | Tests | Reason |
|---|---|---|
| Feed registry (`feeds_test.go:19,29,39,67`) | 4 | `RegisterFeed`/`ResetRegistry` change a package-level registry that the handler reads; must stay serial (or the registry tests stay serial and everything else becomes parallel, which is safe because Go finishes all serial top-level tests before it resumes any parallel one) |
| `captureLogs` callers | 13 call sites | replace the default logger; must stay serial |
| `TestBackoffDuration_*` (`handler_test.go:624-652`) | 4 | none: pure function |
| `TestScheduler_*` with the mock scheduler store (`scheduler_test.go:66-316`) | 8 | none found: each builds its own mock and Prometheus registry |
| DB-backed handler tests that do not capture logs | 18 (Astra's count, including three that use `runRealtimeIngest`, `handler_test.go:682-684,727-775`) | none found |

## 2. Time

Wall-clock in the orchestrator's table (`per-package.tsv`, build included; serial baseline of the whole suite 965 s): internal/ingest 10 s. It runs serially (1.01 tests in flight) because 47 of its 51 top-level tests have no `t.Parallel` (section 1.1).

From `baseline/internal-ingest.jsonl` (`test-timing-report`; report under `runs/store-data/baseline-report/internal-ingest/`).

| What | Value |
|---|---|
| Package elapsed | 7.6 s |
| Run window | 6.98 s; summed test time 6.98 s; 1.01 tests in flight on average |
| First test | `TestEPSSHandler_Success` 4.28 s: container start and template migration (the first `NewTestDB` of the binary) |
| Remaining tests | about 2.7 s, almost all of it 0.06 to 0.11 s per DB-backed test (one clone, two pools, one drop, a few statements), run one at a time |
| Slowest after the first | `TestFeedHandler_OSVBackfillContinuesAcrossJobsThenRunsIncrementally` 0.17 s, `TestFeedHandler_NearDeadlineWithPagesLeft_StopsAndContinues` 0.11 s, `TestHandler_Integration_DataReachesDB` 0.10 s |

## 3. Fakes and helpers

| Fake or helper | Where | Users | Note |
|---|---|---|---|
| `mockAdapter`, `mockMerge`, `mockFactory` | `handler_test.go:22-75` | most handler tests | test the handler's pagination, cursor and failure bookkeeping against a real database; not mock-only (they read `feed_sync_state` back) |
| `failSyncStateStore`, `recordingSyncStore` | `handler_test.go:363-...`, `:439-...` | 4 | wrap the real store |
| `mockSchedulerStore` | `scheduler_test.go:19-64` | 10 | in-memory; the scheduler's decisions are the behaviour under test |
| `captureLogs` | `handler_test.go:372-381` | 10 | duplicates `testutil.CaptureDefaultLog` (`internal/testutil/logcapture.go`), which also refuses a parallel caller through `t.Setenv`, restores the standard `log` writer, and writes context attributes. This package already imports `internal/testutil`, so no import cycle forces the copy. |
| `redirectTransport` | `handler_archive_test.go:26-34` | 1 | sends every request to the test server; `testutil.NewURLRewriteTransport` does the same for one base URL. No cycle forces the copy here either. |

## 4. Tests that cannot fail

None found. The scheduler tests assert the scheduler's enqueue decisions, not values the mock returns.

## 5. Duplicates

`TestBackoffDuration_NegativeInput`, `_Zero`, `_One`, `_Capped` (`handler_test.go:624-652`) are one table of inputs and expected durations written as four functions. Not identical, so no deletion: fold into one table with four named subtests (names `negative_input`, `zero`, `one`, `capped` keep each case visible).

## 6. Placement

None found.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| SD-40 | performance | about 1.5 s of the 7.6 s package: 18 DB-backed tests and 12 pure tests run one at a time; the capturing DB tests (about 1.2 s) stay serial, and container start moves to the first of them | sections 1.1, 2 | Add `t.Parallel()` to every test that neither captures the log nor changes the feed registry. Expected package time about 6 s. | `handler_test.go`, `handler_deadline_test.go`, `epss_test.go`, `scheduler_test.go` | Low: the serial capture and registry tests finish before any parallel test resumes. Check each test for other package-level state before adding the call. |
| SD-41 | inconsistency | 13 call sites of a local log capture | section 3 | Replace `captureLogs` with `testutil.CaptureDefaultLog` and assert on the test's own records (testing-pitfalls section 16) | `handler_test.go`, `handler_deadline_test.go`, `handler_archive_test.go`, `epss_test.go` | Low; the assertions are substring checks on the buffer, which `CapturedLog` supports |
| SD-42 | duplicate | 4 functions, one table | section 5 | One table of four named subtests that keeps the two different assertion shapes: `negative_input` asserts a non-negative result and `capped` compares two inputs, while `zero` and `one` assert exact durations | `handler_test.go` | Low |
| SD-43 | helper | 1 local transport, which redirects every request (unlike `URLRewriteTransport`, which rewrites one prefix) | section 3 | The redirect-everything transport of H-5, in U-feed-3 (`inventory-internal-feed.md`) | `handler_archive_test.go` | Low |

## 8. Proposed fix units

| Unit | Findings | Files | Depends on |
|---|---|---|---|
| U-ingest-1 "ingest tests run in parallel with the shared log capture" (wave 1) | SD-40, SD-41, SD-42 | `handler_test.go`, `handler_deadline_test.go`, `handler_archive_test.go`, `epss_test.go`, `scheduler_test.go` | nothing |
