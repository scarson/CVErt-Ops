# Test-audit records after PRs #373, #374 and #375, and the release of PR #369's files

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Ranks 1b, 1c and 4a marked merged with their measured times; two follow-ups recorded for the feed tests |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | PR #369 (the agent-access work's REST contract follow-ups) merged at 08:56 UTC, which releases its test files; three further slices that session announced, with the files campaign sessions leave alone |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** PR #375 at 08:54 UTC (`3dfe6334`, feed tests without real rate-limit waits), PR #374 at 08:56 UTC (`ea6a26b9`, three corpus tests in `internal/api` in parallel), PR #373 at 08:57 UTC (`40732f8b`, corpus tests in `internal/store` and `internal/merge` in parallel). For each: the whole code diff read, `test-targeted diff-cases` re-run on the PR's logs, the break or race logs read, the timing pairs read with `test-targeted timings`, and the green CI run matched to the PR's head commit with `gh run list`.
- **PR #373's first CI run failed in a package it does not change** (`internal/notify`, the `closedPort` helper race recorded in the previous entry). Its failed job was rerun after the cause was read from the log, and passed. The PR merged on that rerun.
- **PR #375 is accepted with two follow-ups, not blocked on them.** No test in three adapters fails if `Fetch` stops waiting on its limiter; that was true before the PR, so the PR weakens nothing, and the new pins fix the interval and burst. The other follow-up gives the new key-stripping transport in the `epss` golden test an assertion that can fail.
- **PR #377 (the corpus template) was reviewed and not merged.** It edits one line of `dev/testing-pitfalls.md`, which the fan-out-per-event work holds; the `infra` session was asked to take that file out. Its Astra PR review was still to come.

## Quality checks

Documentation only: no test or lint run for this commit. The wave 2 package runs on `dev` have not started: the fan-out-per-event session is running `internal/store` and `internal/alert` as whole packages and asked the orchestrator to hold until its done line.

Full suite: not run since `36c52358`.
