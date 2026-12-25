# Test-suite audit campaign: final handoff (85 fix PRs merged; the full suite passes on dev)

Written by the campaign orchestrator on 2026-12-25. State below was observed at 10:42 UTC on 2026-12-25 unless an entry says otherwise. It follows `2026-12-14-test-suite-audit-campaign-handoff-8.md` in this directory (state on 2026-12-15, waiting on the fan-out pull request). Earlier handoffs hold Sam's brief (handoff-2 and handoff-5) and the standing guardrails (handoff-6).

**The campaign's work is done.** No session has anything assigned, no campaign pull request is open, and the full Go suite passed on `dev` on the Windows host. What is left is for Sam to decide (listed below) and three small record-keeping items.

## Headline state (observed 10:42 UTC on 2026-12-25)

- Repository `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`, was at `064684e6`, the same on the remote, with one uncommitted change (the method document) that this handoff's commit carries. The branch holds documents only, on an old code base.
- `origin/dev` was at `f610de91`. The last commit the campaign ran the full suite on is `8cc57416`.
- No campaign pull request was open. Open to `dev`, all from other sessions: #108 (old, unrelated), #539, #596, #597, #603 (drafts).
- Database test slots: both free. Codex turns of group `cvert-testaudit-`: 0 running, limit 2. No container was running. Docker Desktop was up (engine 29.10.1); the orchestrator had started it between 08:43 and 08:46 UTC after finding it stopped since a host reboot on 2026-12-23.
- The five child sessions were not working and have nothing assigned.

## What shipped since handoff-8

Nothing merged between 2026-12-15 and 2026-12-22: the fan-out pull request the campaign waited on merged as #540 at 16:23 UTC on 2026-12-22, and another campaign on this host reports a usage stop over that week.

| PR | Session | Merged (UTC) | What |
|---|---|---|---|
| #571 | `infra` | 12-22 21:15 | Docs: measured `SeedCorpus` cost and two sentences on test transports in `dev/testing-pitfalls.md` |
| #573 | `store-data` | 12-22 21:28 | Two alert-event expand tests check the row count before their loops |
| #585 | `store-data` | 12-25 08:59 | Digest tests seed CVEs through the merge pipeline |
| #588 | `alert-notify` | 12-25 09:10 | `.gitattributes` line for the email templates; three session tests measured on the database clock |
| #589 | `store-data` | 12-25 09:11 | Last 77 calls of two local store test helpers moved to `TestDB`; helpers deleted |
| #592 | `store-data` | 12-25 09:31 | Seven store tests that passed on an empty result check it first |
| #595 | `store-data` | 12-25 09:52 | Last raw CVE insert in the store tests; `f64Ptr` replaced in the merge tests |
| #601 | `store-data` | 12-25 10:16 | Feed archive tests probe a closed file with `Seek` |
| #602 | `api` | 12-25 10:20 | Documentation command tests read CRLF checkouts; the audit date range test checks its status |
| #604 | `api` | 12-25 10:35 | **Production change:** the connection pool scans `timestamptz` into UTC (decision D20) |

That is nine fix pull requests after handoff-8's 76, so 85 in all, plus #571. Each has its row in `dev/test-suite-audits/2026-12-14/FINDINGS.md`. The orchestrator's documentation pull requests in the same period are #517, #519, #522, #524, #572, #575, #576, #582, #584, #586, #590, #598, #599, #600, #605 and the one that carries this file.

**The final full-suite run** is recorded in `dev/test-suite-audits/2026-12-14/final-run.md`: run 1 on `e5f571a6` failed 20 cases in four packages (tests that depend on the host); run 2 on `8cc57416` passed, 10,947 of 10,958 cases, 11 skipped, in 3 min 32 s.

**Most of two areas' remaining units were done by a pull request from outside the campaign.** PR #574 ("Alert and notification tests", from a cloud session its body names "Token budget orchestration") merged on 2026-12-25 with the candidate-cap change of decision D11 and most held alert, notify and store units. The campaign reviewed it read-only before it merged and reproduced its case comparison and three breaks after: `dev/test-suite-audits/2026-12-14/review-pr-574-alert-and-notify-tests.md`.

## Open for Sam

All of these are in `dev/test-suite-audits/2026-12-14/DECISIONS.md`; the top section has the full text of each. None blocks anything.

1. **Review of decisions D18, D19 and D20**, made without asking. D20 matters most: it is a production change (API timestamps in UTC whatever the server's time zone), merged as PR #604 as an unambiguous, safe correctness fix. Its entry lists what changes for a server outside UTC and what is not covered.
2. **From PR #574:** a test deletion it proposes and did not do (`TestEvaluatorActivation_KeysetPagination`), and two production changes it carried (`RecordAlertEvent` refuses a deliverable fire without a payload; a deleted channel is logged at Info).
3. **Five items of the store, merge and feeds area:** three EPSS tests that always skip; five public store methods nothing calls; 33 that only tests call; 24 with no direct store test; and the `SeedTestCVE` raw-insert helper against the documented rule.
4. **Still open from handoff-8:** the proposed deletion of `TestNullByte_CVEEndpoint`; decisions D8 to D17 for review; whether break tests may change fixture files when restored with `git checkout`; keep-awake for long campaigns.
5. **The account-lockout defect for emails with capital letters** (top of `DECISIONS.md`) looks fixed by PR #536 from another session ("treat account emails as one address whatever their letter case"), and the missing email To header by PR #546. Both are read from the pull request titles only; the campaign did not verify either, and their `FINDINGS.md` rows still say open.
6. **One item of the alert and notify area** that its session calls AN-33 stays with Sam; the orchestrator did not re-read it for this handoff. It is in `dev/test-suite-audits/2026-12-14/inventory-*.md` for that area.

## Small record-keeping items, not done

- The plans of PRs #595 and #601 (`dev/plans/2026-12-25-store-merge-last-findings-plan.md`, `dev/plans/2026-12-25-feed-archive-closed-probe-plan.md`) say "PR to follow" or lack their merge commit. The commits are `e1cd307e` and `be62c671`, recorded in `FINDINGS.md`.
- The `api` session has not recorded PRs #500, #602 and #604 in its own handoff.
- The `FINDINGS.md` rows named in item 5 above.

Each is a one-line documentation edit. A child session was not woken for them.

## Deferred, with what would unblock each

- **A comparison of every package's time and case count with the baseline, and the saving of each fix against its estimate.** Not done. The data is in `baseline-timings.md`, the wave files and `final-run.md`, and in the pairs of runs in each pull request. Unblocked by someone deciding it is worth an hour; the headline figures are in section 8 of `docs/design/test-suite-audit-method.md`.
- **The Vitest suite** was not re-measured after 2026-12-14, and the web app has changed a great deal. Unblocked by a decision to audit it again.
- **`cmd/cvert`** (28 to 32 s in the final runs, new since the baseline, with a test that builds a binary) has not been broken down by cost.
- **Packages other than `internal/api` run only in the host's time zone.** PR #604 made `internal/api` run in UTC+9 on every host. Whether other packages should follow is undecided.

## Things a successor would otherwise rediscover

- **A Windows checkout made before PR #588 keeps CRLF email templates** until `rm internal/notify/templates/*.tmpl` and `git checkout -- internal/notify/templates` are run in it once. `TestRenderDigest_Title` fails there until then.
- **`go test` of `cmd/cvert-ops`, `internal/api` and `web` needs `web/dist`**, built at the commit under test (`cd web && npm ci && npm run build`). The orchestrator's worktree has one built at `e5f571a6`; the web app had not changed by `8cc57416`.
- **Go does not read `TZ` on Windows.** To run a package in another zone, set `time.Local` from a test file.
- **Docker's clock against the host** read under 0.1% fast over 150 s at about 09:55 UTC on 2026-12-25, and 26 to 37 ms behind in absolute terms an hour earlier. Tests no longer depend on either, as far as the campaign found.
- **A background command in the desktop app may be cut off at ten minutes.** Both full runs fitted.
- **Children's unpushed local branches with no further use:** `claude/test-audit-alert-cap` at `66fb117c` (the `alert-notify` session's worktree) and `claude/store-activation-bulk-ingest` at `5c37691a` (the `store-data` session's). They duplicate work that PR #574 landed. They may be deleted when the sessions are archived.
- **Run logs** are under `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\` and `...\2026-12-25\runs\` (`final`, `alert-notify`, `api`; the `store-data` session kept using the 2026-12-14 directory).

## Sessions

| Session | Id | State at 10:42 UTC |
|---|---|---|
| `ta-api` | `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | Not working; nothing assigned |
| `ta-infra` | `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | Not working; finished on 2026-12-22 |
| `ta-store-data` | `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | Not working; area finished by its own statement |
| `ta-alert-notify` | `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | Not working; nothing assigned |
| `ta-web` | `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | Complete since 2026-12-14 |

The two sessions of another repository that share the host (`local_26750a3c-1c4f-45d0-9021-3538daa4647e`, `local_a9fe1f54-2ddb-4f38-9782-566c34d74631`) were sent done lines at 10:39 UTC and are owed nothing.

## Adversarial review of this handoff

- **Naive fresh agent (2 findings applied):** the handoff said "the fan-out PR" without its number, and named decision numbers without saying where they are; both now carry the number and the file.
- **Recency bias (1 applied):** the week with no activity and the fact that most held units were landed by a pull request from outside the campaign were missing from "what shipped"; added, because they explain why nine pull requests closed what handoff-8 described as a longer queue.
- **Seams (2 applied):** PR #604 was merged before its CI could see PR #594, which merged minutes earlier (run 2 covered the combination); and two findings look fixed by other sessions' pull requests that the campaign never verified. Both are now stated where a reader acts on them.
- **Operational guardrails (1 applied):** the template refresh, the `web/dist` build and the `TZ` behaviour on Windows lived only in log entries; they are now in one list here. The rule "read the open-pull-request check before pushing" is in `DECISIONS.md` D19 and section 8 of the method document.
- **Loss-averse (1 applied):** the three undone record-keeping items were only in the orchestrator's messages; they are listed.
- **Session-specific, "a reader who believes 'the suite passes'" (2 applied):** the pass is on one host, at one commit, with `-p 2`, with 11 skips, and `dev` has moved since; the headline and the final line now say the commit and the conditions, and the deferred list says which packages still run in one time zone only. A second pass through all six found nothing further.

## Continuation prompt

```
# CVErt-Ops test-suite audit: closed out, items left for Sam

0. Ground yourself before doing anything else. The state described below was
   observed at 10:42 UTC on 2026-12-25, except where an entry says otherwise.
   The world may have moved since: finding that it did is the normal case, not
   an anomaly. This campaign once resumed after a week and found that other
   sessions had done part of its remaining work.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - What time is it (UTC)? How long since 10:42 UTC on 2026-12-25?
   - In the repository below: what is checked out, is the working tree clean,
     what is the tip, is it on the remote?
   - What is the tip of origin/dev, and which pull requests merged to dev
     since #605?
   - Which pull requests to dev are open now, and which test files do they
     change?
   - What state is each linked child session in?
   - Is Docker Desktop running?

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
          branch claude/beautiful-cannon-c521e3, tip 064684e6 on the remote,
          one uncommitted file that the handoff commit which followed carries
   branch origin/dev                                   tip f610de91
   PR     any campaign pull request                    none open
   PR     108, 539, 596, 597, 603 (other sessions)     open, all but 108 drafts
   job    Codex turns of group cvert-testaudit-        0 running, limit 2
   job    database test slots                          both free
   job    containers                                   none running
   session ta-api          local_10c0e9e4-0883-4331-ab68-faae67129d4b   not working
   session ta-infra        local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199   not working
   session ta-store-data   local_e5a74ceb-412a-47b6-9aed-234d8463f4b0   not working
   session ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2   not working
   session ta-web          local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d   complete
   host   Docker Desktop                               running, engine 29.10.1,
          started by hand between 08:43 and 08:46 UTC after a reboot on 2026-12-23
   run    full Go suite, go test ./... -p 2            PASSED at dev 8cc57416,
          10:35:56 to 10:39:28 UTC; dev has moved since and was not re-run

1. You are picking up the CVErt-Ops test-suite audit campaign of 2026-12-14
   after its work ended. You work for Sam (address him as Sam; no flattery).
   The campaign has nothing in flight. Read, in this order:
   docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-9.md (this
   prompt's source);
   dev/test-suite-audits/2026-12-14/DECISIONS.md, top section and D18 to D20;
   dev/test-suite-audits/2026-12-14/final-run.md;
   docs/design/test-suite-audit-method.md section 8.
   Read handoff-2 and handoff-5 in docs/handoffs only if Sam asks for more
   fix work: they hold his brief and its constraints in full.

2. Do nothing unless Sam asks. If he answers an item under "Open for Sam" in
   the handoff, act on that item only. A deletion of a test, a change to
   production code and any dev-to-main pull request are his to decide; the
   campaign never opened or pushed to a dev-to-main pull request and never ran
   the keptingest tests.

3. If Sam asks for the small record-keeping items, they are three documentation
   edits listed in the handoff ("Small record-keeping items, not done"). Check
   each against dev first: another session may have made it.

4. If Sam asks for more test work, start from live state, not from this
   campaign's plans: list the open pull requests and the test files they
   change, read the result before any push, and run the affected packages on
   this Windows host, where three kinds of failure showed that CI on Linux in
   UTC does not (line endings, the process time zone, file handles). A Windows
   checkout made before 2026-12-25 needs its email templates checked out again
   (the handoff says how).

5. Report the full-suite state as it is: "Full suite: passed at 8cc57416" is
   true only of that commit on that host. If you run it again, say the commit.
```
