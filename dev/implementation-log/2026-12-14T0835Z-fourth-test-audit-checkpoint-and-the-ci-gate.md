# Fourth test-audit checkpoint; green CI becomes a merge criterion

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Fourth checkpoint | `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-4.md` | State at 08:30 to 08:34 UTC: twelve fix PRs merged, three items in flight with what to do when each returns, each session's order of work, what waits on other sessions, seams, and a continuation prompt. Written because the orchestrator's context was about to be compacted and Sam was compacting the child sessions |
| CI gate | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (section 10), `DECISIONS.md` (D9) | PR #355, from another session, made CI run for pull requests to `dev`. A campaign PR that changes code now merges only when its run is finished and green |
| Held files | `CAMPAIGN.md` (section 3) | The real test-file list of the agent-access follow-up, PR #369; `ingest_test.go` is released |
| Findings states | `FINDINGS.md` | PR #367's result in rank 1; the statement that CI changes cannot be checked on `dev` corrected |

No code or test changed.

## Key implementation decisions

- **Green CI was added to the merge criteria without asking Sam,** because CI runs on the merge of a PR with `dev`: one PR that is red on Linux, once merged, makes every later PR's run red, for this campaign and for the other sessions. The local criteria all stay. Recorded as D9 for his review.
- **The orchestrator's own Astra session reviewed PR #367,** which had been opened without a review. The change is `t.Parallel()` on seven tests; the review found nothing, and CI was green on all eleven jobs. That run is the first on Linux with `-race` that covers the campaign's merges up to #362.
- **PRs #363 and #366 were left for after the compaction,** although their CI was green at 08:33 UTC: neither diff had been read, and #363 is a product change.

## Gotchas

- `gh pr checks` reports the checks of the PR's latest commit, but a reading taken while a session is still pushing can be of an earlier run. The handoff says so where the reader acts on it.

## Quality checks

Documentation only: no test or lint run for this commit. For PR #367 the orchestrator read the diff, an Astra round returned no findings, and `gh pr checks 367` showed eleven of eleven jobs passed before the merge.

Full suite: not run since `36c52358`.
