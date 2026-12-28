# Test-suite audit: PR #500 merged; `internal/api` passes whole-package on `dev`

**Date:** 2026-12-14, 22:33 UTC. **Commit:** documents only.

- PR #500 (`b8f5c952`, merged 22:31 UTC), by the `api` session, under decision D17 in `DECISIONS.md` (the dry-run timeout test measures its wait on the database's clock): `TestDryRun_StatementTimeoutAnswersTimeLimit` reads `clock_timestamp()` from the database before each request and after its answer. The 10 s bound is unchanged.
- The orchestrator then ran `internal/api` whole-package on `dev` at `b8f5c952`, 22:32:12 to 22:33:11 UTC: 2,443 cases, 2,442 pass, 1 known skip, 0 fail. Every wave 5 package has now passed on `dev`.
- `wave-5-timings.md`, `FINDINGS.md` section 4, `DECISIONS.md` D17 and the audit `README.md` record it.

Checked by the orchestrator for PR #500: the change, the session's logs (9.86 to 9.88 s for dev's version; 10.013 s on the database clock against 9.849 s in the process for the same wait; the break red at 9.52 s), Astra's answer on orderings as the PR body gives it, and green CI on head `5e8d9f5a`.

Full suite: not run since `36c52358`.
