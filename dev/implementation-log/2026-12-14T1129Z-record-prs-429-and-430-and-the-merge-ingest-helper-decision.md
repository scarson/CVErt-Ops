# Record PRs #429 and #430; the merge tests keep their ingest helper

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #429 (store tests set up memberships and alert rules through the shared helpers) and PR #430 (Google sign-in tests on the shared mock) marked merged |
| Decision | `dev/test-suite-audits/2026-12-14/DECISIONS.md` D13 | `internal/merge` keeps its local `mustIngest`; the shared `MustIngest` is used only where an ingest is setup |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #429 (`da9790b6`, 11:26 UTC) and #430 (`d2e21550`, 11:29 UTC). That makes fifty fix PRs.
- **PR #429 was checked row by row by a subagent that had not seen the PR's account,** because it replaces 117 calls. Its counts matched the PR's (100 and 17; 65 checked, 35 discarded, none expected to fail) and it found every replacement identical in receiver, arguments and position.
- **A condition the orchestrator set for that unit was wrong and was withdrawn.** It assumed the shared membership helper does its own insert; the helper calls the same store method.
- **The merge ingest helper stays** (D13): one copy in its package is not duplication, and the shared helper's "setup:" failure label would misname the behaviour under test.

## Quality checks

- **Tests:** none run for this commit; documentation only. For the two PRs: case comparisons re-run on the sessions' logs (both unchanged), break logs counted, each green CI run matched to its head commit.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
