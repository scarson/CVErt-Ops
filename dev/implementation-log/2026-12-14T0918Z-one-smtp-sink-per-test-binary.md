# One SMTP sink per test binary

**Date:** 2026-12-14
**Branch:** `claude/test-audit-smtp-sink`
**Plan:** `dev/plans/2026-12-14-shared-smtp-sink-plan.md`, Phase 2 (test-suite audit, infra area, shared SMTP sink unit; finding INFRA-6)

## What was built

- **`SharedSMTP(t)`** returns the test binary's one Inbucket sink. It is started on first use through `smtpShare.get`: a `sync.Once` with a cached result, and `errSMTPStartInterrupted` as the result left if the start panics. That is the corpus template's pattern. `sharedSMTPInfo` checks first that `TestMain` called `Run`.
- **`startSMTP`** starts the container with the owner label from `OwnerOption()`, the form without a `testing.T` that the Postgres cluster uses. Any container it got is terminated on every failure path:
  - a failed readiness wait, including when `inbucket.Run` returns a container together with an error;
  - a failed connection read.

  The termination uses a fresh 30 s context, because `Terminate` passes its context to the container removal.
- **`smtpInfo`** is the connection parsing `NewTestSMTP` used to do inline. `NewTestSMTP` calls it and is otherwise unchanged. Its per-call container, `ownedContainer(t)` and the cleanup registered before the error check all stay as they were.
- **`Run`** now calls `closeSharedContainers(shared, sharedSMTP.sink)`, which terminates each container that was started, independently of the other. A binary that used only the SMTP sink therefore removes it too. `Run`'s comment names `NewCorpusDB` and `SharedSMTP` alongside `NewTestDB`.
- The three container mail tests from Phase 1 now use `SharedSMTP`.

## Tests

New file `internal/testutil/smtp_shared_test.go`:
- **No container needed:**
  - `TestSmtpShare_ConcurrentFirstUseStartsOnce`, `_CachesFailedStart` and `_InterruptedStartLeavesError` run on a fresh `smtpShare` with a fake start.
  - `TestSharedSMTPInfo_RequiresRun` is not parallel.
- **On the shared sink:** `TestSharedSMTP_OneServerPerBinary` sends mail through each of the two results.
- **Real containers:**
  - `TestStartSMTP_RemovesContainerThatFailsToStart` uses a readiness strategy that records the container it was given and then fails. The test checks the sentinel error and both owner labels, then that the container is not found and no container has the marker label.
  - `TestCloseSharedContainers_TerminatesSMTPWithoutCluster` checks that the container exists before teardown and is gone after it.

## Quality checks

- Red: BUILD_FAIL (`20261214T091658Z-infra-smtp-p2-red.jsonl`).
- Green: 16 cases (`20261214T091751Z-infra-smtp-p2-green.jsonl`). These are the 13 SMTP tests plus `TestCheckRunner_RequiresRun` and `TestNewTestDB_DropsDatabaseAtCleanup`, for the `Run` change.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- The break tests follow this commit, so that restoring each one from git cannot discard the implementation. Their results are in the next entry.
