# Record PRs #460 and #461; a flaky test in the reroute package

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | The logger-swap defect is fixed at all 14 sites (PRs #455, #460 and #461); a new row for a flaky test in `internal/testutil/reroute`, seen once in CI and under investigation |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #460 (`378d9f0e`, 15:44 UTC) and #461 (`35b6e194`, 15:47 UTC). That makes sixty-four fix PRs. For each: the whole diff read, case comparisons re-run on the sessions' logs (seven packages, each unchanged), the green CI run matched to the head commit.
- **The line counts behind the two conversions were read from the logs, not taken from the PR bodies.** `nvd`: 2 default-logger lines with the fix and 0 with the hand-made swaps. `generic`: 1 and 0. `cmd/cvert-ops`: the later line printed in the serve command's format with the hand-made restore and in `slog`'s own format with the fix, so there the defect double-formatted output instead of losing it.
- **After #461 a search of `dev` finds no hand-made swap in a test file** outside the `defaultlog` package's own tests. Nothing prevents a new one; whether a lint rule can is to be assessed.
- **A flaky test in the campaign's own new package is investigated, not rerun.** `TestTo_LeavesTheCallersRequestUnchanged` failed once in CI under `-race` with "CloseIdleConnections called". The `infra` session was asked for a local reproduction and a root cause before any change, and for whether the 54 sites converted to `reroute` share the exposure. The orchestrator's hypothesis (a parallel test's `httptest.Server.Close` calling `CloseIdleConnections` on the shared default transport) does not explain a failure on a fresh connection and is recorded as a hypothesis.

## Quality checks

- **Tests:** none run for this commit; documentation only.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
