# Test-suite audit campaign: seventh handoff (76 fix PRs merged; waiting on the fan-out work)

> **Written by** the campaign orchestrator on 2026-12-14. Volatile state below was observed at **22:34 UTC** by commands run then, unless an entry says otherwise.
> **Earlier handoffs:** `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-6.md` (state at 20:26 UTC, and the campaign's guardrails), and handoff-5 and handoff-2 in the same directory for Sam's brief and its constraints in full. This document records what changed after handoff-6 and does not repeat them.
> **Authoritative records:** `dev/test-suite-audits/2026-12-14/DECISIONS.md` (decisions and everything flagged for Sam), `FINDINGS.md` (every finding and its state), `CAMPAIGN.md` (rules; section 3 holds, section 10 the merge gate), `wave-5-timings.md` (the last package checks).

## Headline state (observed 22:34 UTC)

- Repository `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, tip was `a915a77e`, pushed, working tree clean before this handoff's own files. `origin/dev` was at `e72573a1`.
- No campaign PR was open. Open PRs to `dev` were #501 (another session's documentation) and #108 (unrelated, old).
- Both database test slots were free. No Codex turn of group `cvert-testaudit-` was running.
- All five child sessions were idle. Nothing was running on the host from this campaign.
- The host had not slept again since 20:13:41 UTC as far as the orchestrator could tell from continuous activity. The keep-awake setting is still Sam's to allow.
- **Full suite: not run since `36c52358`.**

## What merged since handoff-6

Twelve fix PRs, each merged after the orchestrator read the diff and the session's logs and matched green CI to the head commit. Total fix PRs merged to `dev` in the campaign: 76.

| PR | Merge commit | Session | What |
|---|---|---|---|
| #468 | `07292c55` | api | Assertion fixes in three `internal/api` test files (unit API-U6f) |
| #470 | `5d520ac8` | infra | The flaky `reroute` test: `reroute.To` forwards through its own clone of the default transport |
| #474 | `8fcab085` | store-data | Two feed User-Agent tests use their own server's transport |
| #476 | `0346b891` | infra | Lint rule against hand-made default-logger swaps in test files. Sam approved it in the `infra` session and told that session to land it |
| #478 | `59b2e36f` | api | Smoke tests that reach the code their names claim (unit API-U6b) |
| #479 | `77af5ee0` | store-data | Production: `UserAgentTransport.RoundTrip` no longer changes the caller's request. On Sam's instruction to that session |
| #480 | `9d128523` | infra | The fixture transport behind `NewFixtureClient` on its own clone |
| #482 | `27ad21d3` | alert-notify | Production, security: no error text in 5xx problem bodies, the text logged once with the request ID, a null byte in the path or query refused with 400. On Sam's ruling in the orchestrator's chat |
| #484 | `5fed0ddb` | api | Identity-provider mocks share one signing key (48 key generations to 1); two new tests of the ID token's issuer check |
| #489 | `770918eb` | api | SCIM group tests and one delivery test off the shared default transport |
| #495 | `19522fbe` | api | MCP HTTP tests off the shared default transport; one shared helper |
| #500 | `b8f5c952` | api | The dry-run timeout test measures its wait on the database's clock |

Wave 5 package checks ran on `dev` and every package has passed (`wave-5-timings.md`): 17 at 20:34 UTC, and `internal/api` at 22:32 UTC on `b8f5c952` after PR #500.

## Decisions made since handoff-6 (all in `DECISIONS.md`)

- **D15**, tests that share the default HTTP transport: fix the sites that receive bodyless responses in parallel tests, leave the rest. Done in #474, #480, #489, #495. A lint rule for `http.DefaultClient` in tests is not proposed (31 findings today).
- **D16**, the lint rule for default-logger swaps: approved by Sam himself in the `infra` session, which the orchestrator did not know when it wrote the entry.
- **D17**, the dry-run timeout test reads the database's clock instead of comparing two clocks. Lowering its bound was rejected.
- **Record: instructions Sam gave to child sessions directly.** The orchestrator cannot see them. It wrongly called one false and withdrew that. Rule: ask the child for Sam's words and record them.
- **Top section, security defect in 500 bodies:** fixed in #482 on Sam's ruling.

## Open for Sam

1. **Two design questions that block the fan-out work.** The fan-out session (`local_1ee2e349-af30-435c-8fc3-dfe39f9f2856`) reported between 22:17 and 22:24 UTC that its implementation is done on a local branch (`claude/alert-fanout-impl-7f13e9`, not pushed), that Codex round 1's non-design findings are fixed, and that it waits on Sam for two design answers relayed by its coordinator: a claim that enqueues after a suspension commits during its lock wait, and a delayed evaluator fan-out claiming a later resolved fire's payload. After that: Codex rounds 2 and 3, its full-suite run, a PR to `dev`, and Sam decides the merge. **Everything left in this campaign waits on that PR.**
2. **Proposed deletion of `TestNullByte_CVEEndpoint`** (`internal/api/smoke_test.go`): superseded by `TestNullByteRefusal_CVERoutes` from #482. Delete (recommended), fold in, or leave. It is in place until Sam says.
3. **The account-lockout defect** for stored emails with capital letters (top of `DECISIONS.md`), unchanged since handoff-6.
4. **Decisions D8 to D17** for review.
5. **Keep-awake** for the orchestrator's session, and whether break tests may change fixture files in the working tree when restored with `git checkout` (asked in handoff-6, no answer).
6. **The Docker VM's clock** ran 1 to 5% fast against Windows after the 20:13 resume and about 1.6% at 22:19 UTC. No test fails on it now. A restart of the WSL VM would correct it and kills every session's containers; the orchestrator did not do it.

## Waiting on the fan-out PR (unblock: that PR merged to `dev`)

When the fan-out session sends its merge line (if its PR is closed unmerged, ask that session before releasing anything):

- `ta-alert-notify` (`local_78c31985-b5b9-4f74-a647-4b736d5911a2`): the candidate-cap change (plan on branch `claude/test-audit-alert-cap`, decision D11), then its held alert and notify units.
- `ta-store-data` (`local_e5a74ceb-412a-47b6-9aed-234d8463f4b0`): the held alert and notification store test files; it also records #479's merge in its plan with its next PR.
- `ta-infra` (`local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199`): two bullets for `dev/testing-pitfalls.md` (section 9, and the shared-transport rule from D15), and the merge commits of #470 and #480 in their plans.
- The orchestrator: decide per caller whether the bulk CVE helpers (PR #453) are adopted.

The fan-out session will run the full suite before its PR. It was told at 22:33 UTC to merge `dev` first, because PR #500 fixed a test that fails on this host's VM clock.

## Owed by the orchestrator, in order

1. The merge queue for the released units, each against `CAMPAIGN.md` section 10.
2. A wave 6 package check on `dev` for what those units touch (`internal/alert`, `internal/notify`, `internal/store`, `internal/testutil` if changed), one package at a time, with start and done lines to the five other sessions.
3. The final full-suite run, `go test ./... -p 2`, once, on `dev`, announced, with the integration-test orchestrator's quiet window. Read the cost of `cmd/cvert` and `internal/apiclient` there. Check the VM clock against the host first, over at least two minutes, and say what it read.
4. Section 8 of `docs/design/test-suite-audit-method.md`, written from its notes (eight more were added with this handoff), and a final handoff.

`ta-api` (`local_10c0e9e4-0883-4331-ab68-faae67129d4b`) has nothing assigned; it records #500's merge in its handoff with its next documentation PR. `ta-web` (`local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d`) is complete.

## Other sessions (each gets a start and a done line around any whole-package or full run)

| Session | Id | State at 22:34 UTC as far as known |
|---|---|---|
| Fan-out implementation | `local_1ee2e349-af30-435c-8fc3-dfe39f9f2856` | Waiting on Sam, see above |
| Agent access | `local_a769a24b-bc8d-49a5-9c25-8160f7ff927d` | Active; sends a line per PR with its test files. Its PRs since handoff-6 touched `internal/api` MCP and check tests, `internal/apiclient`, `internal/mcpserver`, `cmd/cvert`; all merged except #501 (documentation) |
| Integration-test audit (another repository) | `local_a9fe1f54-2ddb-4f38-9782-566c34d74631` | Active; announces builds and runs; offers the quiet window for the final run |
| Unit-test audit (another repository) | `local_26750a3c-1c4f-45d0-9021-3538daa4647e` | Active; asked for and got one quiet window at 21:36 UTC |
| Org suspension | `local_8ebba107-944d-4e12-920a-8206da546f6b` | Gets start and done lines |

## Seams

- **PR #482 changed two things other work may meet:** every 5xx huma problem now has no `errors[]`, and a request with a null byte in its path or query is answered 400 by middleware before any handler. A test elsewhere that asserted error text in a 500 body, or sent a null byte expecting a handler's answer, would now fail; none was found in CI.
- **`newOwnTransport` in `internal/api/testserver_test.go`** is the package's one helper for a test-owned HTTP transport. `reroute.To` and the fixture transport in `internal/testutil` clone the default transport themselves.
- **The lint rule from #476** refuses `slog.SetDefault` and the `log` package's setters in test files outside `internal/testutil/defaultlog`. A held unit that still swaps the logger by hand will fail lint when it is rebased.
- **PR #409 and the agent-access PRs removed or renamed tests** the campaign did not review; wave 5's comparison names seven removed cases (`wave-5-timings.md`).
- **The fan-out branch has not seen any of today's 76 merges until it merges `dev`.** Its held files were not changed by the campaign, by design.

## Guardrails added since handoff-6

- **A child's report of Sam's instruction is not false because the orchestrator did not see it.** Ask for his words.
- **No fix for an unreproduced cause** held for the flaky test and produced a reusable probe.
- **A clock comparison shorter than a few minutes cannot show a 1% difference.** Do not declare the VM clock healthy from a 30 s sample.
- **Times from `date -u` only** was broken four more times, once in a message a child copied into a PR. Read the clock in the same command that writes the time.
- **No `cd` in a Bash command** was broken twice more when reading another session's log directory. Use full paths.
- **A message to a busy child queues.** Three ready lines crossed with merges already made; they needed no action, and each was checked against what had been verified.

## Adversarial review of this handoff

- **Round 1, naive fresh agent, 2 applied:** session ids added beside each child name; the four authoritative files named at the top.
- **Round 2, recency bias, 1 applied:** the items from handoff-6 that are still open for Sam (lockout defect, keep-awake, fixture question) restated instead of left to the older document.
- **Round 3, seams, 2 applied:** the lint rule's effect on held units; the fan-out branch's distance from `dev`.
- **Round 4, guardrails, 1 applied:** the short clock sample.
- **Round 5, loss-averse, 2 applied:** the bulk CVE helper decision still owed; the plan merge records the children still owe.
- **Round 6, who can unblock what (chosen because the campaign is now blocked entirely on one person's two answers in another session), 1 applied:** the "Open for Sam" list is ordered by what it blocks, with the fan-out questions first.
- A final pass through all six found nothing further.

## Continuation prompt

```
# CVErt-Ops test-suite audit: 76 fix PRs merged, waiting on the fan-out PR

0. Ground yourself before doing anything else. The state described below was
   observed at 22:34 UTC on 2026-12-14, except where an entry says otherwise.
   The world may have moved since: finding that it did is the normal case, not
   an anomaly. This workstation slept twice that day without warning.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - What time is it (UTC)? How long since 22:34 UTC on 2026-12-14?
   - In the repository below: what is checked out, is the working tree clean,
     what is the tip, is it on the remote?
   - What is the tip of origin/dev, and which pull requests merged to dev
     since #502?
   - Which pull requests to dev are open now, and from which branches? Is one
     of them the fan-out work's?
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
          branch claude/beautiful-cannon-c521e3, tip a915a77e on the remote,
          clean before the handoff commit that followed
   branch origin/dev                                   tip e72573a1
   PR     the fan-out work's pull request              not opened; its
          implementation was on a local branch, not pushed (its session's
          report between 22:17 and 22:24 UTC; the orchestrator cannot re-verify)
   PR     any campaign pull request                    none open
   PR     501 in scarson/CVErt-Ops (another session's documentation) open
   job    Codex turns of group cvert-testaudit-        0 running, limit 2
   job    database test slots                          both free
   session ta-api          local_10c0e9e4-0883-4331-ab68-faae67129d4b   idle
   session ta-infra        local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199   idle
   session ta-store-data   local_e5a74ceb-412a-47b6-9aed-234d8463f4b0   idle
   session ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2   idle
   session ta-web          local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d   complete
   host   Docker VM clock against Windows              about 1.6% fast at
          22:19 UTC (one test's two-clock reading); no test fails on it now
   host   keep-awake hold                              not held by this session
          (its request was refused; it is Sam's to allow; do not use another
          session's keep-awake tool)

1. You are the orchestrator of the CVErt-Ops test-suite audit campaign of
   2026-12-14, working for Sam (address him as Sam; no flattery). His standing
   instruction: do not block on asking him things; collaborate with your
   collaborators, make sensible decisions and record them for later review.
   Read, in this order:
   docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-7.md (this
   prompt's source); handoff-6 in the same directory for the guardrails, and
   handoff-5 and handoff-2 for the brief's constraints in full;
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
   his words and record them.

3. Nothing is in flight in the campaign. If Sam has answered an open item
   (handoff-7, "Open for Sam"), act on it: the proposed deletion of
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

5. Owed by you after those merge: package checks on dev for what they touched;
   then the final full-suite run (go test ./... -p 2, once, announced to the
   five other sessions, with the integration-test orchestrator's quiet window,
   after checking the VM clock); then section 8 of
   docs/design/test-suite-audit-method.md and a final handoff. End every
   report with "Full suite: not run since 36c52358" until that run happens.
```
