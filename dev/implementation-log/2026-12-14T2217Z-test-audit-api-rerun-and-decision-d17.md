# Test-suite audit: `internal/api` rerun still fails one test; decision D17

**Date:** 2026-12-14, 22:17 UTC. **Commit:** documents only.

- The orchestrator reran `internal/api` whole-package on `dev` at `ec2e052b` (22:14:48 to 22:15:51 UTC) after a clock sample looked right. 2,438 of 2,443 cases pass; `TestDryRun_StatementTimeoutAnswersTimeLimit` and its parents fail again, answering after 9.91 s for a 10 s statement timeout. The Docker VM clock is still about 1% fast against the host. Recorded in `wave-5-timings.md`.
- The same test passed in wave 4 with about 0.2% to spare, so it is fragile on any host. Decision D17 in `DECISIONS.md`: the test measures its wait on the database's own clock, with the 10 s bound unchanged. Assigned to the `api` session.
- `FINDINGS.md` section 4: the row for this test says so.
- The start line the orchestrator sent for this run gave 22:16 UTC; the run began at 22:14:48. The done lines carry the real times.

Full suite: not run since `36c52358`.
