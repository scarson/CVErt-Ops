# Test-suite audit campaign: eighth handoff (nothing in flight; waiting on the fan-out work)

> **Written by** the campaign orchestrator at Sam's request. Volatile state below was observed at **02:21 UTC on 2026-12-15** by commands run then, unless an entry says otherwise.
> **This document updates** `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-7.md` (state at 22:34 UTC on 2026-12-14). Handoff-7 still holds for: the twelve PRs merged since handoff-6, decisions D15 to D17, what each child does when the fan-out PR merges, the seams and the guardrails. Only what changed in the 3 hours 47 minutes since is written here.
> **Authoritative records:** `dev/test-suite-audits/2026-12-14/DECISIONS.md` (decisions, and everything flagged for Sam, at the top), `FINDINGS.md`, `CAMPAIGN.md` (section 10 is the merge gate), `wave-5-timings.md`.

## Headline state (observed 02:21 UTC on 2026-12-15)

- Repository `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, tip was `6ab6563e`, pushed, working tree clean before this handoff's own files. `origin/dev` was at `f37acb2a`.
- No campaign PR was open. The only open PR to `dev` was #108 (unrelated, old).
- Both database test slots were free. No Codex turn of group `cvert-testaudit-` was running.
- The five child sessions were live and not running: four showed "unread" (a finished turn the user had not opened), `ta-web` "idle". Their last activity was between 21:16 and 22:34 UTC on 2026-12-14.
- The campaign has run nothing on the host since 22:33:11 UTC on 2026-12-14.
- **Full suite: not run since `36c52358`.** 76 fix PRs are merged to `dev`; none since handoff-7.

## What changed since handoff-7

**In the campaign: nothing merged, nothing started, no decision made.** Sam has not answered any open item in this session.

**The fan-out work, on which everything left depends.** Its session (`local_1ee2e349-af30-435c-8fc3-dfe39f9f2856`) had said between 22:17 and 22:24 UTC that its implementation was on a local branch and that it waited on Sam for two design answers. At 02:21 UTC the orchestrator observed:

- `claude/alert-fanout-impl-7f13e9` is now on the remote, at `7477fbe3`, a commit dated 15:00 UTC on 2026-12-14. No PR is open from it. If that session's later fixes exist, they were not on the remote.
- Its merge base with `dev` is `a011c2ee` (12:02 UTC on 2026-12-14). `dev` had 351 commits since.
- Ten files are changed on both sides: `CLAUDE.md`, `PLAN.md`, `dev/implementation-pitfalls.md`, `dev/testing-pitfalls.md`, `internal/notify/export_test.go`, `internal/notify/worker.go`, `internal/store/generated/models.go`, `internal/store/generated/retention.sql.go`, `internal/store/queries/retention.sql`, `internal/store/retention_test.go`. On `dev`, every one of those changes since the base comes from PR #409 (another session's device-bound sessions work). **No campaign PR touched a file the fan-out branch changes**, which is what the holds were for.
- The branch changes 34 test files, among them three in `internal/api` (`alert_events_expand_test.go`, `alert_events_feed_test.go`, `alert_events_test.go`) that the campaign's records did not list as held. No campaign unit touched them.
- The orchestrator sent that session these facts at 02:21 UTC, with the three changes on `dev` its tests will meet (the lint rule of PR #476, the 5xx and null-byte behaviour of PR #482, the database-clock timing of PR #500).

**Other sessions' merges to `dev`**, none overlapping a campaign unit. All are the agent-access session's (`local_a769a24b-bc8d-49a5-9c25-8160f7ff927d`):

| PR | Merged (UTC) | What | Test files of interest to the campaign |
|---|---|---|---|
| #501, #504, #507, #508, #510, #511, #513 | 22:45 to 02:11 | Briefs and plan status | none |
| #505 | 23:16 | CLI reads | `cmd/cvert`: a new `events` subtest under `TestCommandsAgainstARealServer` (one database slot) |
| #506 | 23:49 | CLI watchlist writes | `cmd/cvert` (a `watchlists` subtest of the same test), `internal/apiclient` |
| #509 | 00:59 | MCP write tools | `internal/api`: `mcp_http_test.go`, `mcp_test.go`, `mcp_transport_test.go`, new `mcp_http_write_test.go`, `check_test.go`; `internal/mcpserver`; `docker/compose_test.go` |
| #512 | 02:10 | MCP rule tools | `internal/api`: MCP tests and new `mcp_http_rule_test.go`; `internal/apiclient`; `internal/mcpserver`; new package `internal/alert/dsl/cmd/rulecatalog` |

That session said two more slices follow: CLI rules commands (`cmd/cvert`, one more subtest of the database test) and credential-bearing request IDs (three database-free `internal/api` tests and a middleware placed before chi's request-ID middleware in `server.go`).

**Sent by the orchestrator to the agent-access session between 00:16 and 00:26 UTC on 2026-12-15**, before its MCP work: use the test server's own client or `newOwnTransport` in `internal/api` tests, the lint rule against logger swaps, and PR #482's two behaviours. It confirmed it passed them on, and noted that a 5xx from the real server inside `TestMCPHTTP` now adds an ERROR record against that test's count of six.

**Quiet windows given to the unit-test audit** (`local_26750a3c-1c4f-45d0-9021-3538daa4647e`): 21:36 to 21:46 UTC on 2026-12-14 and 01:47 to 02:14 UTC on 2026-12-15. Both are released.

## Open for Sam (unchanged from handoff-7, in the order of what each blocks)

1. **Two design questions that block the fan-out work**, in that session, relayed by its coordinator: a claim that enqueues after a suspension commits during its lock wait, and a delayed evaluator fan-out claiming a later resolved fire's payload. Everything left in this campaign waits on that work's PR.
2. **Proposed deletion of `TestNullByte_CVEEndpoint`** (`internal/api/smoke_test.go`), superseded by `TestNullByteRefusal_CVERoutes`. Delete (recommended), fold in, or leave. On a yes it goes to `ta-api` as a small PR.
3. **The account-lockout defect** for stored emails with capital letters (top of `DECISIONS.md`).
4. **Decisions D8 to D17** for review.
5. **Keep-awake** for this session; and whether break tests may change fixture files in the working tree when restored with `git checkout`.
6. **The Docker VM's clock** against the host: about 1.6% fast at 22:19 UTC on 2026-12-14, not measured since. No test fails on it now.

## Waiting, and what unblocks it

Everything below waits on one event: **the fan-out work's PR merged to `dev`** (its session sends a line; if the PR is closed unmerged, ask that session before releasing anything). The steps for each child and for the orchestrator are in handoff-7, sections "Waiting on the fan-out PR" and "Owed by the orchestrator, in order", and are unchanged, with three additions:

- **Wave 6 package checks** now also cover what other sessions changed since wave 5: `internal/api` (MCP and check tests, a coming request-ID middleware), `internal/mcpserver`, `internal/apiclient`, `cmd/cvert`, and the new `internal/alert/dsl/cmd/rulecatalog`. CI ran them on their PRs; no whole-package run on this host has.
- **`cmd/cvert`'s database test has grown** by two subtests and will grow by a third. Read its cost in the final full-suite run, as already owed.
- **When the request-ID middleware merges,** check with one `internal/api` run that PR #482's ERROR record still carries the request ID (`TestServerErrorProblem_PlainHandlerErrorIsLoggedNotSent` asserts it).

## Seams added since handoff-7

- **The fan-out branch is 351 commits behind `dev`** and meets PR #409 in ten files. The campaign's 76 merges are not in it. Its full-suite run is only meaningful after it merges `dev`.
- **`TestMCPHTTP` has been changed by four PRs in one evening** (#485, #495 by the campaign, #509, #512). Its parent asserts exactly six ERROR records; PR #482 made any 5xx write one more.
- **Two orchestrators now send facts to each other's agents.** The agent-access session's line per PR, with its test-file list, is how the campaign knew which files were held. Keep answering those lines when a campaign unit is in flight in the same file.

## Guardrails (in addition to handoff-6 and handoff-7)

- **Do not send holds to idle children.** For the second quiet window the orchestrator told the requester its children were idle and sent them nothing; a message to an idle child starts a turn.
- **Before telling another session about its branch, read the branch.** The fan-out facts above came from `git fetch`, `git merge-base` and `git log` on the fetched refs, not from that session's earlier report.

## Adversarial review of this handoff

- **Round 1, naive fresh agent, 2 applied:** said at the top which parts of handoff-7 still hold, so a reader knows to open it; session ids given where a session is first named.
- **Round 2, recency bias, 1 applied:** the evening was almost all other sessions' notices, so the open items for Sam were restated in full and not left as "see handoff-7".
- **Round 3, seams, 2 applied:** the fan-out branch's distance from `dev` with the ten shared files; `TestMCPHTTP`'s four changes and its ERROR count.
- **Round 4, guardrails, 1 applied:** no holds to idle children.
- **Round 5, loss-averse, 2 applied:** the request-ID middleware's effect on PR #482's log record; the three `internal/api` files the fan-out branch changes that the campaign had not listed as held.
- **Round 6, staleness of a waiting state (chosen because the campaign did nothing for almost four hours and the risk is a successor acting on a picture that other sessions have since changed), 2 applied:** wave 6 widened to the packages other sessions changed; the fan-out session's earlier statement ("local, not pushed") replaced by what the remote showed.
- A final pass through all six found nothing further.

## Continuation prompt

```
# CVErt-Ops test-suite audit: 76 fix PRs merged, waiting on the fan-out PR

0. Ground yourself before doing anything else. The state described below was
   observed at 02:21 UTC on 2026-12-15, except where an entry says otherwise.
   The world may have moved since: finding that it did is the normal case, not
   an anomaly. This workstation slept twice on 2026-12-14 without warning.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - What time is it (UTC)? How long since 02:21 UTC on 2026-12-15?
   - In the repository below: what is checked out, is the working tree clean,
     what is the tip, is it on the remote?
   - What is the tip of origin/dev, and which pull requests merged to dev
     since #513?
   - Which pull requests to dev are open now, and from which branches? Is one
     of them from claude/alert-fanout-impl-7f13e9 (the fan-out work)?
   - What state is each linked child session in?
   - Does the Docker VM's clock agree with the host's, measured over at least
     two minutes?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so a handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A pull request's state is authoritative only for whether THAT pull request
     merged. Work whose commits were cherry-picked, applied by hand, or
     superseded lands while its pull request reads closed-unmerged. When
     pull-request state and the target branch's contents disagree, the contents
     win: confirm a change is really absent before re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here (decisions, rationale, seams, conditions) still stands. State having
   moved usually means work described as pending has already landed; that is
   not a reason to redo it. If it moved in a way this document does not account
   for (unfamiliar commits, a force-push, someone else's work in flight), stop
   and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3
          (clone https://github.com/scarson/CVErt-Ops.git)
          branch claude/beautiful-cannon-c521e3, tip 6ab6563e on the remote,
          clean before the handoff commit that followed
   branch origin/dev                                   tip f37acb2a
   branch origin/claude/alert-fanout-impl-7f13e9       tip 7477fbe3, no pull
          request open from it, 351 commits behind dev
   PR     any campaign pull request                    none open
   PR     108 in scarson/CVErt-Ops (unrelated, old)    open
   job    Codex turns of group cvert-testaudit-        0 running, limit 2
   job    database test slots                          both free
   session ta-api          local_10c0e9e4-0883-4331-ab68-faae67129d4b   not running
   session ta-infra        local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199   not running
   session ta-store-data   local_e5a74ceb-412a-47b6-9aed-234d8463f4b0   not running
   session ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2   not running
   session ta-web          local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d   complete
   host   Docker VM clock against Windows              UNVERIFIED since 22:19
          UTC on 2026-12-14, when it read about 1.6% fast
   host   keep-awake hold                              not held by this session
          (its request was refused; it is Sam's to allow; do not use another
          session's keep-awake tool)

1. You are the orchestrator of the CVErt-Ops test-suite audit campaign of
   2026-12-14, working for Sam (address him as Sam; no flattery). His standing
   instruction: do not block on asking him things; collaborate with your
   collaborators, make sensible decisions and record them for later review.
   Read, in this order:
   docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-8.md (this
   prompt's source, what changed in the last hours);
   handoff-7 in the same directory (what each child does when the fan-out pull
   request merges, what the orchestrator owes after, seams, guardrails);
   handoff-6 for the standing guardrails, and handoff-5 and handoff-2 for the
   brief's constraints in full;
   dev/test-suite-audits/2026-12-14/DECISIONS.md (top section, D8 to D17);
   CAMPAIGN.md sections 3, 5, 7 and 10 in the same directory; FINDINGS.md;
   wave-5-timings.md.

2. Constraints that never change: never run the keptingest tests; never delete
   a test or edit a golden fixture; never open or push to a dev-to-main pull
   request; at most two database-backed go test processes at once, each with
   -p 2 or lower; a product defect on a security path whose fix is a real
   decision is recorded for Sam, not fixed; every pull request is merged only
   after you have read its diff and evidence yourself and its CI is green on
   its head commit (CAMPAIGN.md section 10); take every time from date -u, in
   the same command that writes it; search code with git grep on origin/dev,
   not in your working tree; when a child says Sam told it something, ask for
   his words and record them; send no message to an idle child unless it has
   work to do.

3. Nothing is in flight in the campaign. If Sam has answered an open item
   (handoff-8, "Open for Sam"), act on it: the proposed deletion of
   TestNullByte_CVEEndpoint goes to ta-api as a small pull request only on
   his yes.

4. When the fan-out work's pull request merges (the session
   local_1ee2e349-af30-435c-8fc3-dfe39f9f2856 sends a line; if it is closed
   without merging, ask that session before releasing anything): tell
   ta-alert-notify to start the candidate-cap change and its held units, tell
   ta-store-data to start the held store files, tell ta-infra to write its two
   pitfalls bullets, and decide per caller whether the bulk CVE helpers are
   adopted. Held units must pass the lint rule from pull request 476 and may
   meet the changes of pull request 482.

5. Owed by you after those merge: package checks on dev for what they touched
   and for what other sessions changed since wave 5 (internal/api,
   internal/mcpserver, internal/apiclient, cmd/cvert,
   internal/alert/dsl/cmd/rulecatalog); then the final full-suite run
   (go test ./... -p 2, once, announced to the five other sessions, with the
   integration-test orchestrator's quiet window, after checking the VM clock);
   then section 8 of docs/design/test-suite-audit-method.md and a final
   handoff. End every report with "Full suite: not run since 36c52358" until
   that run happens.
```
