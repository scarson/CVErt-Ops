# Test-audit records after PRs #356 and #358

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Tenant-isolation tests listed for Sam | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | PR #356 made `TestWithBypassTx_SetsSessionVar` and `TestOrgTx_FailClosed` able to fail; the entry gives each test's old weakness, the new check and the break that shows it red |
| Findings states | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Six rows marked merged with their measured results: the store tests of PR #356 and the Vitest helpers, fixtures and 18 strengthened tests of PR #358 |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (section 3) | PR #355, from outside the campaign, changes `.github/workflows/ci.yml` and would make CI run for pull requests to `dev`; the infra session's CI unit waits for it |
| Method notes | `docs/design/test-suite-audit-method.md` (section 8) | Six observations from the fix half, written down as they happened |

No code or test changed.

## Key implementation decisions

- **PRs were merged on their bodies and the orchestrator's own checks** when the owning session had already moved to its next unit. For PR #358 the checks were: the three helper modules read in full, the two assertion commits read line by line, `expect(` calls per spec file counted on `dev` and on the PR head, `test-targeted diff-cases` between full runs, and the failure counts in two break logs.
- **The alert session was not stopped** to make it read a queued change of priority. It was running break tests, and a stopped turn could leave a mutated production file in its worktree. The other session was asked for a current estimate of when its third task starts.
- **The fan-out session was told about a dependency no file list shows:** `TestAdminListDeliveries` (new file, PR #356) calls a helper from a file that session holds and expects one delivery row per rule and channel.

## Gotchas

- A message to a session in the middle of a turn waits until that turn ends. Two messages about a deadline sat unread for more than fifteen minutes.
- `sed -i` run after a `cd` in the same Bash call left the shell in the subdirectory for the next call. Later calls use paths from the worktree root.

## Quality checks

Documentation only: no test or lint run for this commit. The orchestrator ran `test-targeted diff-cases` and `test-targeted cases` on existing logs for PRs #356 and #358.

Full suite: not run since `36c52358`.
