# Record the watchlist dialog fix (PR #363) in the test-audit decisions

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Decision record | `dev/test-suite-audits/2026-12-14/DECISIONS.md` ("Product defect: two dialogs show 'validation failed' without the field message") | The fix as merged in PR #363, what the review rounds added, and the other places in `web/src` that show only a problem's `detail`, left for Sam |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | The dialog-defect row marked fixed |

No code or test changed in this commit.

## Key implementation decisions

- **PR #363 was merged by the orchestrator** after reading `problems.ts` and both dialog changes and confirming that all eleven CI jobs had passed on the PR's final commit `eb4c0ddf` (the run list shows which commit each run was on; `gh pr checks` alone does not).
- **The other detail-only call sites were not assigned.** Whether their endpoints send `errors[]` on a 422 is not known, and changing eight more screens is outside what Sam ruled on.

## Quality checks

Documentation only: no test or lint run for this commit. With #363 merged the web area of the campaign is complete: Vitest 694 cases on the PR head, as its session reported and its CI job `Test: Web` confirmed.

Full suite: not run since `36c52358`.
