# CI workflow PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-ci-workflow` (PR #423)
**Context:** test-suite audit of 2026-12-14, infra area, the CI unit (INFRA-18, INFRA-20, INFRA-22).

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 28) found no blocking workflow regression and gave the verdict "Mergeable". It raised three points:

- **The comment on "Test: Other"'s vet step was inaccurate.** It said the api and store test jobs "do not vet". They have no standalone vet step, but `go test` still runs its restricted vet checks there. This commit corrects the comment. It belongs with the INFRA-18 commit, so revert both together.
- **INFRA-20 makes a stack dump likelier, not certain.** The limit runs per test binary from when that binary starts. "Test: Other" runs many binaries in one `go test`, so a binary that starts late and then hangs can still reach the job limit first. The INFRA-20 log entry and the PR body now say so.
- **INFRA-18 changes the failure path.** If "Test: Other"'s frontend build (`npm ci`) fails, its vet does not run, and a store vet diagnostic waits until the frontend is fixed. Before, the store shards vetted independently. The workflow is red either way. The PR body records this.

## Quality checks

The PR's own CI run is the check. This change is to a comment, so it alters no step.
