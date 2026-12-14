# Test-suite audit, `web` area: handoff

Written by the `web` session (`ta-web`, `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d`) of the CVErt-Ops test-suite audit campaign. It covers only the Vitest work in `web/`. The campaign as a whole is handed off in [the orchestrator's campaign handoff, third checkpoint](2026-12-14-test-suite-audit-campaign-handoff-3.md), and its rules are in [`CAMPAIGN.md`](../../dev/test-suite-audits/2026-12-14/CAMPAIGN.md) (section 5: Codex limits; section 7: a fix must not weaken the suite; section 10: PR criteria).

Terms: the *orchestrator* is the session that started this one (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`) and merges its PRs. *Astra* is the Codex collaborator (`gpt-6.3-astra`, high effort, `codex-collab` session `cvert-testaudit-web`).

## Headline state

Observed 2026-12-14 08:18–08:19 UTC.

- `origin/dev` was at `a6734155` (the merge of PR #361).
- PR #363 (watchlist dialog validation messages), branch `claude/test-audit-web-dialog`, head `9cc9ac17`, was open against `dev`. It is the last PR of this session's assignment.
- Branch `claude/test-audit-web-handoff` carries this document and the plan's record of the #361 merge.
- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-web-0b5099`, with `web/node_modules` installed.
- No Codex turn or other background job of this session was running.

## What shipped

| PR | Content | Merge | Vitest cases |
|---|---|---|---|
| #327 | Inventory and findings for the Vitest suite | `8dadfc5e` | 696 |
| #343 | Deleted two components nothing imported (`FeedStatusView.vue`, `ErrorAlert.vue`) with their specs | `9b8a1973` | 677 |
| #354 | Six DOM-free specs run under node; `reka-ui` pre-bundled | `ecd69159` | 677 |
| #358 | Shared spec helpers, typed fixtures, teardown, 18 strengthened assertions | `81cd24cb` | 677 |
| #361 | Real-router tests for the route-parameter watches of `CveDetailView` and `InvitationView` | `a6734155` | 679 |
| #363 | Watchlist dialogs show the server's validation messages | open | 685 |

The plan for #343, #354, #358 and #361 is [`dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md`](../../dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md); all four phases are recorded as shipped.

## What is left

1. **PR #363.** If it merged, this session's assignment is complete; send the closing report and stop. The orchestrator then adds the `DECISIONS.md` line it promised for this product fix. If it is open, there is nothing to do unless a `<ci-monitor-event>` or a review comment arrives. If it was closed unmerged, check whether `dev` already contains the change in `AddItemDialog.vue` before redoing anything, then ask the orchestrator.
2. **For the `DECISIONS.md` line:** the dialogs read `errors[]` only on a 422, and the same few lines are in both dialogs. The question of putting them in `web/src/lib/api/problems.ts` instead went to the orchestrator and got no answer, so the copies are the default taken.

## Follow-ups outside this assignment

None of these was changed. Each is for the orchestrator or Sam to place.

- **400 responses carry the Go decoder's error text.** `writeBodyDecodeFailure` (`internal/api/contract.go`) puts `err.Error()` into `errors[].message`. Astra reported that this can include Go type names, JSON paths and request-derived property names, which would contradict the comment on `writeProblemWithErrors` that no response echoes request data. I confirmed the `err.Error()` call, not what the text can contain.
- **Other screens may hide validation messages the same way.** `GroupDialog`, `InviteMemberDialog`, `CreateOrgView` and `AdminUsersView` show only `detail`. I did not check whether their endpoints send `errors[]`.
- **Two candidates for `dev/testing-pitfalls.md`** (outside the `web` area, so not added): a fake API error shaped unlike the server's lets a spec pass while the screen is wrong; a view spec that mocks `useRoute` cannot fail when a route-parameter `watch` is removed.
- **`AdminFeedsView.vue`, the routed feeds page, has no spec** (found while the unused `FeedStatusView.vue` was being removed).
- **Dependabot:** `git push` printed 3 alerts on the default branch (2 high, 1 low). Not looked at.
- **Inventory findings left unactioned on purpose:** the two client-mock styles and two ways of faking a network failure (`WEB-8`), and the table-shaped test blocks (`WEB-9`), both described in [the web inventory](../../dev/test-suite-audits/2026-12-14/inventory-web-vitest.md).

## Guardrails from this session

- Run Vitest only through `test-targeted` (`/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted vitest --cwd web ...`). With several `-t` titles, compare the cases that ran against the expected list.
- `codex-collab` enforces the campaign's Codex turn limit itself; do not create slot directories.
- Commit the specs before breaking production code for a break test. Afterwards restore only the named production files, after `git status` shows nothing but the breaks. The permission check denied a directory-wide `git checkout --` that would have discarded uncommitted specs.
- A break run that reports `CASES: 0` did not compile and proves nothing. Changing `||` to `??` next to another `||` needs parentheses. Do not cite `...081439Z-web-dialog-fallback-break`; the valid run is `...081449Z-web-dialog-fallback-break-2`.
- Do not move `auth-client-responses.test.ts` to the node environment (the plan's Phase 1 says why: Node has `navigator.locks`, jsdom does not).
- Start no Claude agents except the toolsmith. Change only `web/`, `dev/plans/` and `dev/implementation-log/` (this document is the exception, written at Sam's request). One implementation-log entry per commit.
- No CI ran on PRs to `dev` at the time of writing. PR #355 (CI on PRs to `dev`) was open; if it has merged, PRs now get checks.
- Run logs: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\web\`. Codex briefs: `...\2026-12-14\codex\web-turn-NNN.md`.

## Review of this handoff

The author read the written draft once against each lens below. No separate reviewer.

| Round | Lens | Changes made to the draft |
|---|---|---|
| 1 | Fresh reader | none |
| 2 | Recency bias | added the inventory findings left unactioned |
| 3 | Seams | recorded that this branch also carries the plan's record of the #361 merge |
| 4 | Guardrails | none |
| 5 | Loss | none |

### Round 6 — whether each cited run proves what it is cited for — 0 findings applied

The session's PRs rest on run logs. The full-suite runs cited for #358 (`dde33c31`), #361 (`cdce51f9`) and #363 (`9cc9ac17`) were each made on the content of the commit named. The one break run that failed to compile is already marked above as not evidence.

## Continuation prompt

```
# CVErt-Ops web test audit: close out PR #363

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 08:19 UTC. The world may have moved since; that is
   the normal case, not an anomaly.

   Answer these before acting. An error or an empty result is information, not
   a malfunction: a missing remote branch usually means it merged and was
   deleted.
   - Per repository: what is checked out, is the tree clean, what is the tip,
     is the handed-off commit on a remote, do the branches still exist?
   - Per PR: open, merged, or closed-unmerged; merged as what commit; what do
     its checks say?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. When PR
     state and the target branch's contents disagree, the contents win; confirm
     a change is really absent before re-creating anything.

   Where this text and live state disagree about anything volatile, live state
   is right. Decisions, rationale and guardrails still stand. State having moved
   usually means pending work has landed, which is not a reason to redo it. If
   it moved in a way this text does not account for, stop and ask.

   What to check, and what it looked like when observed:
   repo  C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-web-0b5099
         (clone https://github.com/scarson/CVErt-Ops)
   branch claude/test-audit-web-dialog  tip 9cc9ac17  clean, pushed
   branch claude/test-audit-web-handoff  holds the handoff document
   branch origin/dev  tip a6734155
   PR    363 (watchlist dialog validation messages)  open
   PR    361 (route-parameter tests)  merged as a6734155
   PR    355 (CI on PRs to dev, another session's)  open
   jobs  none running for this session

1. Read docs/handoffs/2026-12-14-test-audit-web-handoff.md (on branch
   claude/test-audit-web-handoff until it merges): what shipped, what is left,
   follow-ups and guardrails for the `web` area of the test-suite audit.

2. If PR 363 merged: the assignment is complete. Report that to the
   orchestrator session with the follow-ups listed in the handoff, and stop.
   If it is still open: wait for the orchestrator to merge it; act only on CI
   failures or review comments. If it closed unmerged: confirm the change to
   AddItemDialog.vue and CreateWatchlistDialog.vue is absent from dev, then ask
   the orchestrator before redoing it.
```
