# Record PRs #423, #424, #426 and #427; outcomes of two decisions

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Decision outcomes | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | D10: the one request-helper adoption PR merged and no second follows. D12: the CI workflow PR merged, with what the orchestrator checked in its run |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #423 (CI workflow), #424 (OSV advisory orders in one database), #426 (`groups_test.go` on the shared helpers) and #427 (container tests count only not-found as removed) marked merged |
| Method notes | `docs/design/test-suite-audit-method.md` section 8 | Six notes added: case comparisons across two packages, the ten-minute limit on background commands, an unannounced product PR that held 28 test files, a defect found by replacing a fake, break mutations that did not bite, and checking a fast green CI step against a run without the change |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #424 (`ecda5011`, 11:09 UTC), #423 (`9af85aaf`, 11:17 UTC), #426 (`a2b038bb`, 11:18 UTC), #427 (`97a03968`, 11:20 UTC). That makes forty-eight fix PRs.
- **PR #423 was held for its body, not for its code.** Its run was green at 11:15 UTC. It merged after the body stated the durations as single runs that establish no saving per job, and gave the removed vet steps' own durations as the saving.
- **PR #426's helper is not identical to the ten it replaces.** The shared helper sends no content type for an empty body and no cookie for an empty token. The orchestrator searched the callers for either case and found none before merging.
- **No second request-helper adoption PR.** About 7 % of one file's lines, no run time and no defect found do not justify the review cost of further files.

## Quality checks

- **Tests:** none run for this commit; documentation only. For the four PRs: case comparisons re-run on the sessions' logs for #424 (six added, none removed) and #426 (same); break logs counted; each green CI run matched to its head commit.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
