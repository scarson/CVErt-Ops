# Test-suite audit: wave 5 package checks on `dev`

**Date:** 2026-12-14, 20:34 to 20:42 UTC. **Commit:** documents only.

## What was done

The orchestrator ran the 18 packages changed since the wave 4 checkout, once each, on a detached checkout of `dev` at `d6b1ea27`, one `go test` process at a time through `test-targeted`. Results and case counts are in `dev/test-suite-audits/2026-12-14/wave-5-timings.md`.

- 17 packages pass.
- `internal/api` fails one test, `TestDryRun_StatementTimeoutAnswersTimeLimit`: the correct 503 arrived after about 9.6 s where the test requires 10 s. It failed again in two of three runs alone.

## Finding

The 10 s timer is Postgres's `statement_timeout`, on the Docker VM's clock. The stopwatch is the test process's, on Windows. The VM clock was measured 4.9% and 1.0% fast against the host in two samples, with the offset stepped back between them. The VM had booted at 20:15:56 UTC, two minutes after the host resumed from sleep. Recorded in `FINDINGS.md` section 4 and as a papercut. No code was changed and the VM was not restarted, because a restart kills every session's containers.

## Decisions

- The failure is recorded as an environment fault and the test is left as it is: its lower bound shows the answer came from the statement timeout.
- The removed cases that the comparison with wave 4 shows in `internal/store` (5) and `internal/api` (2) belong to PR #409, another session's work, and are listed by name in the wave document.

## Checks

Case comparison against wave 4 with `test-targeted diff-cases` for `internal/testutil`, `cmd/cvert-ops`, `internal/store` and `internal/api`. No lint or build step: documents only.

Full suite: not run since `36c52358`.
