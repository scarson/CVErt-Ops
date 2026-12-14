# Test-audit records after PRs #389, #390 and #393

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | The shared SMTP sink (PR #389), the DSL tables (PR #390) and the header-injection test fix (PR #393) marked merged; the helper-request table says which requests are delivered |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PR #385 merged: a new package in the default run, with what its generator test costs and does offline |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** PR #389 at 09:35 UTC (`ca012670`), PR #390 at 09:39 UTC (`0c2d7183`), PR #393 at 09:39 UTC (`3524dbfb`), and the documents-only PR #391. For each code PR: the code diff read, including the changes made after its Astra PR review; `test-targeted diff-cases` re-run on its logs; the break logs read; the green CI run matched to the head commit.
- **PR #390 got a second, independent comparison before it merged.** It turns 80 test functions into table rows and moves eight cases between packages, which is the kind of change in which an assertion is lost without any test failing. Besides the PR's own Astra review, the orchestrator had a subagent compare every one of the 88 old functions with its replacement, read-only and without the PR's description of itself: 68 equal, 20 stronger (the validation error rows now name a field and a message), none weaker or missing. The two reviews agree. The comparison also listed three latent weaknesses in the table runners that affect no current row; they are assigned as a follow-up and did not hold the merge.
- **The case comparison for PR #390 needs both packages' logs.** With the `internal/alert/dsl` logs alone, eight rename lines do not match, because the eight moved cases come from `internal/alert`. With both packages' before and after logs the result is 0 removed, 133 added, no rename line unmatched.

## Quality checks

Documentation only: no test or lint run for this commit.

Full suite: not run since `36c52358`.
