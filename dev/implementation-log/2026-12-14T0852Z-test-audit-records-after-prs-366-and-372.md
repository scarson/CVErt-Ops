# Test-audit records after PRs #366 and #372: two decisions and a flaky helper

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Decision D10 | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | After the API helper pilot (PR #366): the bulk conversion of `internal/api` tests to the caller helpers is not assigned; a test that compares the helpers with real registration and login is; one small request-helper PR goes last |
| Decision D11 | same file | Two rulings on the candidate-cap plan: the small-cap tests may drop below one page under stated conditions, and that PR may run `internal/alert` as a whole package once |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Rows updated for PR #366 (rank 4f and the `internal/api` duplication row), PR #372 (rank 3) and the deferred candidate-cap change (rank 2); a new row for the flaky `closedPort` helper; a note on `internal/worker`'s container start |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | PR #372's three tests in files the fan-out work holds, and the arrangement for whole-package runs with that session |
| Method notes | `docs/design/test-suite-audit-method.md` section 8 | Three notes: a pilot that could not measure on a shared host, "cannot pass falsely" against "cannot fail falsely", and reading a red CI job before rerunning it |

No code or test changed in this commit.

## Key implementation decisions

- **PR #366 merged at 08:41 UTC (`3c6cfc3d`) and PR #372 at 08:46 UTC (`e10ac0eb`),** each after the orchestrator read the whole diff, re-ran `test-targeted diff-cases` on the PR's before and after logs (the same case set in every comparison), read the break logs for the failing lines the PR bodies quote, and confirmed with `gh run list` that the green CI run was on the PR's head commit. For #372 the per-test times were read from the two control-run logs with `test-targeted timings`.
- **D10 follows Astra's correction.** The orchestrator's draft treated the pilot's one usable timing pair as an upper bound on the saving. Astra (orchestrator's turn 5) pointed out that one pair bounds nothing; the decision stands on the certain review cost against a saving that is not established.
- **The `closedPort` race was accepted in the review of PR #372 and should not have been.** Both the PR's Astra review and the orchestrator noted that the port can be taken and accepted it because that cannot make the new assertion pass. CI then showed the same helper failing an older test in PR #373's run. The fix is assigned to the `alert-notify` session ahead of its other units; the failed job was rerun only after the cause was read from the log.
- **A correction to a note written earlier in this commit's drafting:** `internal/worker`'s Postgres container already starts lazily, on the package's one `NewTestDB` call, so "start it lazily" is not a fix. The findings text says what the only saving would be.

## Quality checks

Documentation only: no test or lint run for this commit.

Full suite: not run since `36c52358`.
