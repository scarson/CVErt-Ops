# Record PRs #436, #437, #438 and #440; the one removed test case

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Decision | `dev/test-suite-audits/2026-12-14/DECISIONS.md` D14 | The one test case the campaign removed outright (`TestWithoutNVDAPIKey_DropsTheHeader`), why, and the test that covers it now |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #436 (golden tests on the shared fixture client), #438 (the shared transport test requires the caller's header unchanged) and #440 (the Ryuk test in parallel) marked merged; a CI failure from a Docker Hub image pull recorded as observed once; two helper units assigned to the `infra` session |
| Wave 4 record | `dev/test-suite-audits/2026-12-14/wave-4-timings.md` | The subtest with a generated name is fixed by PR #437 |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #438 (`e94590e0`, 11:47 UTC), #436 (`da034e41`, 11:48 UTC), #437 (`b021a22c`, 11:49 UTC), #440 (`47549d13`, 11:52 UTC). That makes fifty-four fix PRs.
- **#438 before #436, on purpose.** #436 removes a test whose third assertion (the caller's header stays exactly as set) the shared test did not make until #438. Merged in the other order, `dev` would have been without that assertion between the two merges.
- **A removal was decided without waiting for Sam** (D14), under the standing instruction not to block: the removed test's subject no longer exists and an equivalent test covers the replacement.
- **The orphan-sweep test's remaining false pass is recorded, not fixed.** Another test binary's sweep can remove the test's container first. Making the sweep report what it removed would turn a rare false pass into a rare false failure on a shared host.
- **A registry pull failure in CI is not acted on after one occurrence.** A pull step with retries is the fix if it recurs.
- **PR #440's CI does not exercise the Ryuk test,** because CI disables Ryuk. The evidence for it is the session's local runs, including the failing run with a fixed session ID and no fix.

## Quality checks

- **Tests:** none run for this commit; documentation only. For the four PRs: case comparisons re-run on the sessions' logs for #436 (four packages unchanged, one case removed in `epss`); break logs counted; each green CI run matched to its head commit.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
