# Inventory: `internal/worker`

Area `alert-notify`. Audited commit `36c52358`. Static analysis plus the baseline log `baseline/internal-worker.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 4 | `INV --summary --format md internal/worker` |
| Top-level tests | 29, all parallel | same |
| Test cases including subtests | 29 | `TTR B/internal-worker.jsonl` |
| `NewTestDB(` | 1 call site, reached by 2 tests through `runPastDeadline` (`pool_deadline_integration_test.go:18`) | `INV --summary` ("test helpers") |
| `time.Sleep` | 11 in `pool_test.go`: lines 214, 267, 474, 505, 537 (50 ms each), 635 (3 s), 672 (50 ms in a handler), 686 (5 s), 728, 763, 773 (inside `synctest.Test`, virtual time) | `INV --summary`; `grep -n 'time.Sleep' internal/worker/*_test.go` |
| `time.After` timeouts | 10 (5-15 s upper bounds on a channel wait; they cost nothing when the test passes) | `INV --summary` (`After`) |
| Fakes | `fakeJobStore` (`pool_test.go:20`), function fields per method | read |

## 2. Time

From `TTR B/internal-worker.jsonl`: package elapsed 9.7 s, run window 9.0 s, summed 29.9 s.

| s | Test | Why |
|---|---|---|
| 9.00 | `TestRunQueue_ConcurrentProcessing` (`pool_test.go:581`) | Waits for three real 2 s poll ticks (`pollInterval`, `pool.go:30`) for the handlers to start, then `time.Sleep(3 * time.Second)` for one more tick |
| 7.85 | `TestProcessOne_HandlerTimesOut_JobRecordedDead` | Postgres container start (about 5.8 s) plus a 2 s job deadline |
| 7.84 | `TestProcessOne_HandlerSucceedsAtDeadline_JobRecordedSucceeded` | same |
| 5.00 | `TestRunQueue_ConcurrencyOneIsSequential` (`pool_test.go:650`) | `time.Sleep(5 * time.Second)` |
| 0.05 each | 5 tests | 50 ms startup sleeps before cancelling |

The window is set by `TestRunQueue_ConcurrentProcessing`. With the two `runQueue` tests in a `synctest` bubble, the window would be the deadline tests' 7.85 s: a saving of about 1.2 s of package wall-clock and 14 s of summed sleeping.

## 3. Sleeps: what each waits for

| Line | Waits for | Replacement |
|---|---|---|
| 635 (3 s) | A fourth poll tick, to show no fourth handler starts while three are blocked | `synctest.Test`: advance virtual time past one more `pollInterval`, then `synctest.Wait()`; assert `maxRunning` |
| 686 (5 s) and 672 (50 ms) | Several ticks, to show handlers never overlap at concurrency 1. With a 2 s poll and a 50 ms handler the handlers would not overlap even without the semaphore, so the test proves little (Astra) | `synctest.Test`; block the first handler across two virtual ticks, assert no second start, release it, assert the second job runs |
| 214, 267, 537 (50 ms) | "Start has begun" before cancelling | `synctest.Wait()` inside a bubble |
| 474, 505 (50 ms) | Same, for `runStaleRecovery` | See section 4 |
| 728, 763, 773 | Already virtual (`synctest.Test`) | Keep |

## 4. Tests that cannot fail

| Test | Problem |
|---|---|
| `TestRunStaleRecovery_CallsRecoverAndStops` (`pool_test.go:453`) | `runStaleRecovery` first calls `RecoverStaleJobs` after `staleCheckInterval` = 1 minute (`pool.go:33,299`); the test cancels after 50 ms, and never reads `recoverCalls`. It proves only that the loop stops on cancel. The name claims more |
| `TestRunStaleRecovery_ErrorContinues` (`pool_test.go:485`) | Same: the error path is never reached, `calls` is never read |
| `TestRunQueue_ConcurrencyOneIsSequential` | See section 3: passes without the concurrency limit |

Fix for all three: run in a `synctest` bubble, advance past one or two `staleCheckInterval`s, and assert the call counts (and, for the error case, that a second tick still calls the store, with the error log captured).

## 5. Duplicates

`TestStartWithImmediateCancel`, `TestStartMultipleQueuesShutdown`, `TestRunQueue_ContextCancellationStops`, `TestRunStaleRecovery_CallsRecoverAndStops` and `TestRunStaleRecovery_ErrorContinues` all assert "returns within 5 s after cancel" on different entry points. Not identical (different functions and queue counts); no deletion proposed.

## 6. Output hygiene

70 lines from the default logger, 9 of them ERROR, each provoked on purpose by a test (claim, complete and fail-job errors from `fakeJobStore`, four handler failures, a missing handler, a recovered panic) and none asserted, the rest INFO ("worker queue started", "stale recovery started", ...), in the baseline log (`grep '"Action":"output"' B/internal-worker.jsonl | grep -cE ' (INFO|WARN|ERROR) '`). The pool logs through `slog` package functions, so a test cannot give it its own logger without either `testutil.CaptureDefaultLog` (serial) or a production change that injects a logger.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-30 | performance | 1.2 s package wall-clock, 14 s summed sleep | section 2 | `synctest.Test` for the two `runQueue` tests | `pool_test.go` | Low: `synctest` is already used in this file |
| AN-31 | cannot-fail | 3 tests | section 4 | `synctest`, advance virtual time, assert calls | `pool_test.go` | Low |
| AN-32 | performance | 0.25 s | five 50 ms startup sleeps | `synctest.Wait()` | `pool_test.go` | Low |
| AN-33 | output hygiene | 70 lines | section 6 | Inject a logger into `Pool` (production change, small) or leave as is. Needs a decision | `pool.go`, `pool_test.go` | Low |

## 8. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-worker | AN-30, AN-31, AN-32 (AN-33 only if approved) | `internal/worker/pool_test.go`; for AN-33 also `pool.go`, `pool_bugfix_test.go` and `pool_deadline_integration_test.go` | No |
