# Test-suite audit: PRs 592 and 595 merged; the store, merge and feeds area is finished

Written at 09:52 UTC on 2026-12-25 by the campaign orchestrator. Merge times
are GitHub's.

| PR | Merged (UTC) | Commit | What |
|---|---|---|---|
| 592 | 09:31:18 | `13fa6020` | Seven store tests that passed on an empty result check it first |
| 595 | 09:52:28 | `e1cd307e` | Last raw CVE insert in the store tests goes through the merge pipeline; `f64Ptr` replaced in the merge tests |

These are the campaign's fix pull requests 81 and 82.

## What the orchestrator checked

- **592:** read the code diff (additive only); CI green on head `977cd5ac`,
  11 of 11; read the status of all sixteen break runs in their meta files
  (each new version FAIL; each old version PASS, except the old filter test
  against a filter that returns every rule, which already failed). Not
  re-run: the case comparison (26 cases) and the test merge against draft
  pull request 591.
- **595:** read the code diff; counted 23 `f64Ptr` calls replaced and the
  definition removed; CI green on head `b0cefca2`, 11 of 11; the three break
  runs of the status filter read FAIL in their meta files. Not re-run: the
  case comparisons.

## Decisions recorded

- D19 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`: pull request 592
  merged although draft pull request 591 changes the same file, because the
  two changes do not touch.
- The five items of this area that wait on Sam are at the top of the same
  file.

## State of the campaign's sessions

`infra`, `alert-notify`, `store-data`, `api` and `web` have nothing assigned.
The children's unpushed local branches (`claude/test-audit-alert-cap` at
`66fb117c`, `claude/store-activation-bulk-ingest` at `5c37691a`) have no
further use.

## Owed by the orchestrator

The final full-suite run on dev, `go test ./... -p 2`, once. With 82 campaign
pull requests and about 60 from other sessions since the last whole-package
checks of most packages, the wave 6 package checks and the final run are one
run. Before it: refresh the email templates in the orchestrator's worktree
(pull request 588's note), compare Docker's clock with the host over at least
two minutes, and send a start line to the sessions that are live.

Full suite: not run since `36c52358`.
