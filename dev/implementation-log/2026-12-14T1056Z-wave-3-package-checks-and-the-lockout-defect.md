# Wave 3 package checks on dev; a lockout defect recorded for Sam

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Wave 3 record | `dev/test-suite-audits/2026-12-14/wave-3-timings.md` (new), `README.md` (index entry) | Fourteen packages run on `dev` at `2a6953e4` after the corpus template was adopted, all passing; `internal/store`, `internal/api` and `internal/alert` as timing runs, across all three waves and the baseline |
| Decision record | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | At the top, for Sam: the account lockout never engages for a stored email with capital letters. D8: the clone-strategy experiment's outcome (not adopted). D12: three CI workflow changes go ahead as one PR |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PRs #407, #408, #411, #413, #414, #415 and #417 marked merged; the lockout tests' state corrected; the lockout defect and two product observations added to section 7 |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PR #395 merged and PR #419 opened |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks** (10:24 to 10:53 UTC): #407 (`d20275cf`), #408 (`9f1f9cd2`), #411 (`0a389205`), #414 (`2a6953e4`), #413 (`7437522b`), #415 (`11102c84`), #417 (`52907ccb`), and the documents-only #410 and #412. For each code PR: the code diff read, including changes made after its Astra review; the case comparison re-run on its logs; break and race logs read; the green CI run matched to the head commit. That makes forty-one fix PRs.
- **The lockout defect is recorded, not fixed.** It is on a security path and each of its three fixes changes behaviour users can see, so the brief reserves it for Sam. The orchestrator confirmed the mechanism by reading `lockout.go` and the two queries; the `api` session's probe is the evidence of the effect.
- **The store and API timing pairs were repeated** because their first pairs disagreed (32.20 s and 37.83 s; 66.33 s and 55.21 s). The cause was first taken to be another repository's build; that orchestrator's corrected time stamps showed the build had ended before the window, and the runner's slot wait (4.08 s on one run) points at the campaign's own child sessions. The second store pair (25.69 s and 25.36 s) is the measurement.
- **A quiet window was asked for and given.** Two orchestrators of another repository held their CPU-heavy work from about 10:42 to 10:52 UTC.
- **PR #417 was accepted without a break test.** Its one behavioural change is a setup error that now fails the test, which cannot pass vacuously.

## Quality checks

- **Tests:** `test-targeted go --whole-package` on a detached checkout of `dev` at `2a6953e4`, one process at a time, no `-race`. `internal/store` 774 cases (four runs), `internal/api` 2,171 with one skip as before (four runs), `internal/alert` 268 (two runs); once each: `internal/merge` 351, `internal/notify` 474, `internal/ingest` 62, `internal/secure` 20, `internal/alert/dsl` 430, `internal/testutil` 78, `internal/feed/redhat` 45, `msrc` 20, `ghsa` 67, `epss` 53 (three skips, the tests that always skip), `generic` 145 (one skip, as in the baseline). All PASS. Logs: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-3\`.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
