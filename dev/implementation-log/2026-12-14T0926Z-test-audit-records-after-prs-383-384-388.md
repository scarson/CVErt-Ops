# Test-audit records after PRs #383, #384 and #388

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | The drift guard for the API caller helpers (PR #383), the `internal/secure` writer log assertions (PR #384) and the ingest and merge test clean-up (PR #388) marked merged; one more `internal/api` test that passes on an empty database recorded, with its fix authorized |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PR #382 merged (its files released) and its agent-guide slice opened as PR #386 |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** PR #384 at 09:23 UTC (`2292dcdd`), PR #383 at 09:25 UTC (`657b9d52`), PR #388 at 09:26 UTC (`db792d41`). For each: the whole code diff read (for #383 also the changes made after its Astra PR review), `test-targeted diff-cases` re-run on its logs, the break and race logs read for the lines the PR body quotes, and the green CI run matched to the head commit with `gh run list`.
- **PR #388's case set is not the same before and after, on purpose.** Four `TestBackoffDuration_*` functions became one test with four named subtests. The comparison shows exactly those four names removed and the parent plus four subtests added; the assertions are unchanged, and a break of the backoff base fails two of the subtests.
- **An assertion change was authorized for `TestCheckIntegration_GoldenCorpusNoCursors`.** The `api` session found that it passes on an empty database. Strengthening it is inside the campaign's scope (tests that pass with the behaviour broken); it is its own commit in that session's next PR, shown failing on an empty database.

## Quality checks

Documentation only: no test or lint run for this commit.

Full suite: not run since `36c52358`.
