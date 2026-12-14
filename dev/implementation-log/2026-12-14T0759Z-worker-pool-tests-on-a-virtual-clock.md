# Worker pool tests on a virtual clock

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-worker-synctest`
> **Plan:** `dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md`, Phase 2 (test-suite audit findings AN-30, AN-31, AN-32 in `dev/test-suite-audits/2026-12-14/inventory-internal-worker.md`)

## What was built

| Test | Change |
|---|---|
| `TestRunStaleRecovery_CallsRecoverAndStops` | Runs in a `synctest` bubble past one and two `staleCheckInterval`s and asserts one, then two `RecoverStaleJobs` calls with `staleThreshold`. It never reached the call before (the ticker is one minute, the test cancelled after 50 ms) |
| `TestRunStaleRecovery_ErrorContinues` | Same, with a failing store: asserts the loop calls again after an error, and two ERROR records naming the store error. Serial: it captures the default logger |
| `TestRunQueue_ConcurrentProcessing`, `TestRunQueue_ConcurrencyOneIsSequential` | Count starts per virtual poll tick instead of sleeping 3 s and 5 s. The concurrency-one test now holds the first handler across two ticks, so it fails without the semaphore; before, a 50 ms handler and a 2 s poll could not overlap anyway |
| `TestStartWithImmediateCancel`, `TestStartMultipleQueuesShutdown`, `TestRunQueue_ContextCancellationStops` | `synctest.Wait()` in place of 50 ms sleeps |

## Key implementation decisions

- **No receive waits on a goroutine that may never act.** A live ticker keeps supplying virtual-time events, so a handler that never starts or a goroutine that misses its return would not deadlock the bubble. The tests advance known durations, call `synctest.Wait()`, and check `done` and the start counts without blocking (`assertClosed`). A regression that spins without blocking would still hang `synctest.Wait()`; the runner's timeout is the backstop there.
- **No production change.** The recovery error is asserted through `testutil.CaptureDefaultLog`; a logger on `Pool` (finding AN-33) is left for Sam.

## Quality checks

- **Tests:** the seven tests through `test-targeted`: before PASS, package elapsed 10.08 s (`20261214T075436Z-worker-before.jsonl`); after PASS, 0.39 s (`20261214T075719Z-worker-after.jsonl`); `--count 3 --race` PASS. Case set unchanged.
- **Break tests:** `RecoverStaleJobs` not called; the loop returning after an error; the semaphore made unbounded. Each turned the intended tests red and was restored.
- **golangci-lint** `--allow-parallel-runners ./internal/worker/...`: 0 issues.
- **Full suite:** not run since `79215625`.
