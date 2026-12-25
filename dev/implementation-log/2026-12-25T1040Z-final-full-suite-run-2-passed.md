# Test-suite audit: the full suite passes on dev on the Windows host

Written at 10:40 UTC on 2026-12-25 by the campaign orchestrator.

- Run 2: `go test -json -count=1 -p 2 -timeout=600s ./...` on dev `8cc57416`,
  10:35:56 to 10:39:28 UTC. Exit code 0. 10,958 cases: 10,947 pass, 0 fail,
  11 skip. 51 packages pass.
- Against run 1 (`e5f571a6`, 20 failures) by case name: 0 removed, 38 added,
  and the 20 failed cases all pass.
- Merged between the runs, all read by the orchestrator before merging:

| PR | Session | Merged (UTC) | Commit | Checked by the orchestrator |
|---|---|---|---|---|
| 601 | `store-data` | 10:16:52 | `be62c671` | Code diff; CI on head `e91cd22e`. Break logs not opened |
| 602 | `api` | 10:20:27 | `bc7eaebc` | Whole diff; CI on head `aabf3be7` |
| 604 | `api` | 10:35:21 | `8cc57416` | Whole diff; one production pool and no other connect hook; CI on head `35998f47`. Merged before the child's ready line, its two conditions having been checked directly (PR 594 merged and 604 still mergeable; PR 603's head unchanged) |

  These are the campaign's fix pull requests 83 to 85. Pull request 604 is a
  production change; decision D20 in
  `dev/test-suite-audits/2026-12-14/DECISIONS.md` says what it does.
- CI ran on pull request 604 before pull request 594 merged, so CI did not
  test that combination. Run 2 did.
- The record of both runs is
  `dev/test-suite-audits/2026-12-14/final-run.md`.

## State

All five child sessions have nothing assigned. No campaign pull request is
open. Owed by the orchestrator: section 8 of
`docs/design/test-suite-audit-method.md` and a final handoff.

Full suite: passed at `8cc57416` (10,947 of 10,958 cases pass, 11 skip, on the Windows host with `-p 2`).
