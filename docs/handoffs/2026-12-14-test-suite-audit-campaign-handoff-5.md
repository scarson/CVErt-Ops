# Test-suite audit campaign, 2026-12-14: fifth checkpoint, twenty-seven fix PRs merged

Written by the orchestrator session (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`, branch `claude/beautiful-cannon-c521e3`). It replaces the fourth checkpoint (`2026-12-14-test-suite-audit-campaign-handoff-4.md`) as the place to resume from. The second checkpoint in the same directory still holds the table of other sessions on the host and the guardrails; they are not repeated here.

Sam's standing instruction for the night: "do not block on asking me things - collaborate with your collaborators and make sensible decisions and record them for later review."

## Headline state

Every line in this section was read at 09:42 UTC on 2026-12-14 from the commands named, and is a reading, not a fact about now.

- `git status`, `git log`: this worktree was on `claude/beautiful-cannon-c521e3` at `0478654d`, pushed, with one uncommitted edit (`dev/test-suite-audits/2026-12-14/DECISIONS.md`, the D8 order change), committed together with this file right after the reading.
- `git log FETCH_HEAD` after `git fetch origin dev`: `origin/dev` was at `12453bed` (the merge of docs PR #394).
- `gh pr list --base dev --state open`: no campaign PR was open. Open and not the campaign's: #386 (agent guide, the agent-access session) and #108 (old, documents).
- `list_sessions`: ta-alert-notify, ta-api and ta-store-data were working; ta-infra had just been sent its next unit; ta-web was idle with its work complete.
- `codex-collab group list`: group `cvert-testaudit-` limit 2, no turn running. The orchestrator's own Astra session `cvert-testaudit-orch` had done 5 turns.
- `test-targeted slots`: slot 1 held by ta-alert-notify (`./internal/alert`, label `tmpl-after-count2`), slot 2 free.
- No background command of the orchestrator was running.
- Full suite: not run since `36c52358`. Fifteen packages ran on `dev` between 09:01 and 09:16 UTC, all passing (`dev/test-suite-audits/2026-12-14/wave-2-timings.md`).

## What merged since the fourth checkpoint

Fix PRs, in merge order, each merged by the orchestrator after reading its diff and its evidence, re-running the case comparison, and matching a green CI run to the head commit:

| PR | Session | What |
|---|---|---|
| #363 | ta-web | Watchlist dialogs show the server's field messages for a 422 (product fix; completes the web area) |
| #366 | ta-api | Test server, request and caller helpers, piloted on the org tests |
| #372 | ta-alert-notify | Three SMTP failure tests dial a closed port |
| #375 | ta-store-data | Feed tests without real rate-limit waits; pins of the production limiters |
| #374 | ta-api | Three corpus tests in `internal/api` in parallel |
| #373 | ta-store-data | Corpus tests in `internal/store` and `internal/merge` in parallel |
| #379 | ta-alert-notify | Small packages: logs asserted, waits removed |
| #380 | ta-alert-notify | `closedPort` returns a port no test server can be given |
| #377 | ta-infra | Corpus template and `testutil.NewCorpusDB` |
| #384 | ta-alert-notify | `internal/secure` writer tests assert their log records |
| #383 | ta-api | Drift guard for the caller helpers; worker-goroutine `t.Fatalf` fix |
| #388 | ta-store-data | Ingest tests parallel with the shared log capture; one merge helper |
| #389 | ta-infra | One SMTP sink per test binary with per-test mailboxes |
| #390 | ta-alert-notify | 80 DSL test functions as named table rows |
| #393 | ta-alert-notify | The header-injection test decodes the right field |

With the twelve of the fourth checkpoint that makes **twenty-seven fix PRs**. The orchestrator's running count in its reports was one short from PR #374 onward (it said "sixteen" where seventeen was right); the list above is the record.

Orchestrator's documents PRs since: #371, #378, #381, #387, #392, #394. Child documents PR: #391. Other sessions' merges that matter to the campaign: #369 (released API and store test files), #382, #385 (a new package in the default run), #365, #376.

## Decisions since the fourth checkpoint

All in `dev/test-suite-audits/2026-12-14/DECISIONS.md`, each marked as decided by the orchestrator for Sam's review:

- **D10.** After the API helper pilot (#366): the bulk conversion of `internal/api` tests to the caller helpers is not assigned, because the saving could not be established and each conversion needs a per-test check. A drift guard was assigned and has merged (#383). One small request-helper PR goes last in ta-api's queue.
- **D11.** Two rulings on the candidate-cap plan: the small-cap tests may drop below one page under stated conditions, and that PR may run `internal/alert` as a whole package once, after a line to the orchestrator.
- **D8, order change (09:42 UTC).** In `internal/testutil`: after unit 4, the `TestDB` store helpers and the `MockOIDC` options come before the bulk CVE builder; unit 5 is cut to a fifteen-minute experiment; an exported fixture client is added.
- **Not a numbered decision, recorded in the method document:** the orchestrator merged #372 knowing it pointed three more tests at a helper with a known race. CI showed the race three minutes later in #373's run. #380 fixed the helper.

## In flight, with what to do when each returns

No PR was open at the reading. Each session's current unit:

1. **ta-alert-notify: corpus-template adoption in `internal/alert`** (five tests: `dryrun_lookback`, `kev_fields`, `product_candidate_form`, and both `SeededCorpus` tests in `product_match`). When its PR opens: check the swap-to-`NewTestDB` break per file, the timing pair with its control test (`TestDryRunRule_RefusesNegativeLookback`), race x3, and what it says about clock-written columns for the activation test. `watchlist_cve_test.go` stays on the direct seed (held).
2. **ta-api: `API-U1`.** `t.Parallel` on the corpus and NVD golden tests in `cves_test.go`; `NewCorpusDB` for corpus readers; a new positive assertion in `TestCheckIntegration_GoldenCorpusNoCursors` as its own commit, shown failing on an empty database; and, as the last commit, a one-line wrapper change in `openapi_security_test.go` (only `newSecurityFixture` and a new function beside it, nothing from line 160 down, because PR #386 edits that file from about line 168). `TestGetCVEFixStatus_SeededCorpus` stays on `SeedCorpus`.
3. **ta-store-data.** Its last report named `U-store-1` as next. Three messages were queued for it and may not have been read: do the corpus adoption in `internal/store` first (three tests); PR #369 released the watchlist test files and `org_read_only_tx_test.go` and may already have fixed call sites in its `U-store-1` list; two follow-ups for its next feed unit (a test per adapter that fails when `Fetch` stops waiting on its limiter; an assertion that the `epss` golden fixture server never receives the NVD key). Check its next report against all three.
4. **ta-infra: D8 unit 4** (`NewTestDB` closes its two `*sql.DB` handles), then the order in D8 as changed.

## Sessions: what comes next for each

Session ids are for `SendMessage`. A message to a session in the middle of a turn is read only when that turn ends; this reordered ta-alert-notify's work three times tonight.

| Name, id | After its current unit, in order |
|---|---|
| ta-alert-notify `local_78c31985-b5b9-4f74-a647-4b736d5911a2` | Guards in the DSL table runners (tiny PR, three latent weaknesses listed in the #390 row of `FINDINGS.md`); `internal/notify/email_test.go` moved to `SharedSMTP` and the shared readers; then only work that waits on the fan-out PR (see Deferred). Its handoff: `docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff.md` |
| ta-api `local_10c0e9e4-0883-4331-ab68-faae67129d4b` | `API-U3` (mail tests onto `SharedSMTP`, with a receipt assertion per test; the 14 password-reset tests off the host's port 1025); the three `TestDBLockout_*` tests on the real store; middleware-hygiene and smoke-assertion units; one request-helper PR starting with `groups_test.go` |
| ta-store-data `local_e5a74ceb-412a-47b6-9aed-234d8463f4b0` | `U-store-1` (discarded setup errors, minus what #369 fixed); `U-feed-2` with the two follow-ups; `U-store-6` when its helper exists |
| ta-infra `local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199` | Unit 5 experiment; `TestDB` store helpers (ask ta-store-data for signatures); `MockOIDC` options; exported fixture client; bulk CVE builder; the CI unit last |
| ta-web `local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d` | Nothing. Web area complete |

## Deferred, and what releases each

- **The candidate-cap change** (four serial tests, about 64 s of `internal/alert`'s 127 s in wave 2). Waits for the fan-out session's PR (session `local_1ee2e349-af30-435c-8fc3-dfe39f9f2856`, branch `claude/alert-fanout-impl-7f13e9`). That session had finished five of its tasks and started the sixth (retention) at about 09:32 UTC; Sam decides when its PR merges, and it sends a line when it does. The cap plan is reviewed (four Astra rounds) and committed on branch `claude/test-audit-alert-cap` at `6b165405`, plan only. Acceptance criteria: `DECISIONS.md`, "Production changes: Astra's answer and what was decided", plus D11.
- **Everything else the fan-out work holds:** the list in `CAMPAIGN.md` section 3, and the held edits ta-alert-notify keeps in its handoff (the trailing colon in three SMTP dial assertions; the `dev/testing-pitfalls.md` sentence ta-infra keeps in its handoff).
- **`key_scope_inventory_test.go` and `openapi_security_test.go` from line 160 down:** held by the agent-access session's PR #386 until it merges; it sends a line.

## Seams

- **The fan-out session and `internal/retention`.** Its sixth task changes retention. Since #379 the retention runner tests fail on any warning or error they do not name (`newTestRunner` in `runner_log_test.go`). It was told at about 09:32 UTC.
- **The fan-out session's whole-package runs.** It and the orchestrator tell each other before either runs `internal/store`, `internal/alert`, `internal/api` or `migrations` as a whole package. It announced a run of `internal/store` and `internal/retention` at about 09:37 UTC; its done line had not arrived at the reading.
- **The integration-test orchestrator** (`local_a9fe1f54-2ddb-4f38-9782-566c34d74631`, another repository) now announces only work that loads the host for more than about a minute, and offered to hold its agents for a quiet window. The orchestrator said it would ask at most twice: for one more set of package timing runs, and for the final full run.
- **New packages in the default run:** `internal/textclean` (#382) and `internal/apiclient/gen` (#385). The second has a test that runs a code generator as a subprocess: 0.57 s with a warm module cache, 7.18 s cold, and a clear failure when the cache is cold and the host is offline. The final full run measures both.
- **CI and flakes.** One flake was seen and fixed (#380). If a CI job fails in a package the PR does not touch: read the failing line, find the cause, record it in `FINDINGS.md` and assign the fix, and only then rerun the job.

## Small things not yet done

- **Wave 3.** After the three corpus-adoption PRs merge: `internal/alert`, `internal/api` and `internal/store` on `dev`, twice in a row each, announced first, in a quiet window agreed with the integration-test orchestrator; then `wave-3-timings.md`. Any other package a merged PR touched runs once.
- **End of campaign:** `go test ./... -p 2` once on `dev`, announced to every session on the host and in a quiet window, recorded; section 8 of `docs/design/test-suite-audit-method.md` written from its notes (thirteen notes are collected there now); a final handoff.
- For the method document: consider committing example briefs (a child's brief, an Astra review brief, the row-by-row comparison brief used for #390) under `docs/design/`, with names and paths made generic.
- The orchestrator's worktree is switched to a detached `dev` commit for whole-package checks and back afterwards. Check `git status -sb` shows the branch before editing records.
- Still open for Sam and waiting on nothing (top section of `DECISIONS.md`): how his cap of eight counts a session that only waits on its own Codex turn; `SeedTestCVE` against the raw-SQL rule; three always-skipping `epss` tests; five store methods with no production caller; a logger on `worker.Pool`; the other places in `web/src` that show only a problem's `detail`; D8 to D11.

## Guardrails added since the fourth checkpoint

- A PR that folds or moves more than a handful of tests gets a row-by-row comparison by a fresh subagent that has the before and after files and has not read the PR's description, in addition to the rename map and the PR's own Astra review.
- "It cannot pass falsely" is not enough for a new test dependency; ask whether it can fail falsely, because a false failure blocks every session's merges under the CI gate.
- A timing pair includes a control test that does only the shared setup, in the same invocation (#372 got a clean result from two runs this way; the #366 pilot, without one, got none from ten).
- Take every time from `date -u`. Three of the orchestrator's messages this checkpoint carried a guessed time that was a few minutes ahead.
- The orchestrator's ten-minute command limit also applies to a background command. Eight whole-package runs took 9 min 57 s; split longer sets.
- `test-targeted diff-cases` for a change that moves cases between packages needs both packages' before and after logs, or the rename map shows unmatched lines.

## Priority queue

1. Review each child PR as it opens, in the order they arrive; the criteria are unchanged (`CAMPAIGN.md` section 10 and D9). For the three corpus-adoption PRs, also check the swap-to-`NewTestDB` break and the clock-column statement.
2. When ta-store-data next reports, check its unit against the three queued messages (In flight, item 3).
3. Relay merges: the fan-out PR (releases the cap change and the held alert, notify and store units; tell ta-alert-notify and ta-store-data), PR #386 (tell ta-api).
4. Wave 3 after the adoption PRs, in a quiet window.
5. Record at each milestone: `FINDINGS.md` states, `CAMPAIGN.md` section 3, an implementation-log entry per commit, a documents-only PR merged without waiting for CI.
6. End of campaign: the full run, section 8 of the method document, a final handoff.

## Review of this handoff

Six passes were made over this file before it was committed, each from one point of view, with the findings applied:

1. **A reader with no context.** Added what "wave" means by pointing at the wave documents, the session ids beside each name, and the meaning of "held".
2. **Recency.** The decisions of the first hour of this checkpoint (D10, D11, the #372 error) were under-represented beside the last merges; added the Decisions section.
3. **Seams.** Added the retention seam, the new packages in the default run, and the `openapi_security_test.go` line limit.
4. **Guardrails.** Moved six rules out of the narrative into their own section. The first four are also in the method document or `CAMPAIGN.md`; the last two (the ten-minute command limit, the two-package case comparison) are so far only here and in implementation-log entries, and belong in the method document's final text.
5. **What would be lost.** The three messages queued for ta-store-data, the miscount of fix PRs, and the detached-checkout habit existed only in the session; all three are written down above.
6. **Measurement honesty (chosen for this session).** Checked every number in this file against `wave-2-timings.md` and the PR records: the alert figure is the second run of the pair, and no saving is claimed for #366 or #388.

A final pass over all six found nothing further.

## Continuation prompt

```
# CVErt-Ops test-suite audit: fix half, adoption PRs and the final run

0. Ground yourself before doing anything else. The state described below was
   observed at 09:42 UTC on 2026-12-14, except where an entry says otherwise.
   The world may have moved since; finding that it did is the normal case, not
   an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out (a branch, or a detached commit),
     is the working tree clean, what is the tip, where is origin/dev?
   - For each PR named: open, merged or closed-unmerged; merged as what
     commit; what do its checks say?
   - For each session, Codex turn, slot and background job listed: still as
     described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so a handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win: confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this prompt and live state disagree about anything
   volatile, live state is right and this prompt is stale. Decisions,
   rationale, deferral conditions and guardrails still stand. State having
   moved usually means work described as pending has already landed; that is
   not a reason to redo it. If it moved in a way this prompt does not account
   for (unfamiliar commits, a force-push, someone else's work in flight), stop
   and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo      C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3
             (github.com/scarson/CVErt-Ops) branch claude/beautiful-cannon-c521e3,
             tip 0478654d, pushed; one uncommitted edit to
             dev/test-suite-audits/2026-12-14/DECISIONS.md, committed with the
             fifth handoff right after the reading; origin/dev at 12453bed
   PRs       no campaign PR open. Open and not the campaign's: 386 (agent
             guide; holds key_scope_inventory_test.go and
             openapi_security_test.go from line 160 down), 108 (old)
   merged    27 fix PRs: 343 345 347 350 353 354 356 358 359 361 362 367 363
             366 372 375 374 373 379 380 377 384 383 388 389 390 393; each
             confirmed when merged, not re-queried afterwards
   sessions  ta-alert-notify local_78c31985-b5b9-4f74-a647-4b736d5911a2,
             ta-api local_10c0e9e4-0883-4331-ab68-faae67129d4b and
             ta-store-data local_e5a74ceb-412a-47b6-9aed-234d8463f4b0 working;
             ta-infra local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199 just sent its
             next unit; ta-web local_bbf054f2-a5a7-4e13-a4c4-ebbc9cc72e9d idle,
             complete
   codex     group cvert-testaudit- limit 2, no turn running; the
             orchestrator's own session cvert-testaudit-orch had done 5 turns
   runner    database slot 1 held by ta-alert-notify, slot 2 free
   jobs      no background command of the orchestrator was running
   other     the fan-out session local_1ee2e349-af30-435c-8fc3-dfe39f9f2856 was
             in its sixth task (retention) and had announced a whole-package
             run of internal/store and internal/retention at about 09:37 UTC;
             its done line had not arrived. Its PR was not open
   tests     full suite not run since 36c52358; fifteen packages ran on dev
             between 09:01 and 09:16 UTC, all passing
             (dev/test-suite-audits/2026-12-14/wave-2-timings.md)

You are the orchestrator of a test-suite audit of CVErt Ops (Go 1.27,
PostgreSQL 18, Vue 3). The audit is done and the fix half is well advanced:
child sessions write fixes for one area each, and you review and merge their
PRs to dev, sequence the units that depend on each other or on other sessions'
work, and measure. Sam is the user; address him as Sam. His standing
instruction for the night: "do not block on asking me things - collaborate
with your collaborators and make sensible decisions and record them for later
review."

Read first, in this order:
1. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-5.md (this
   checkpoint: each session's current unit and what to check when its PR
   opens, what comes next for each, what is deferred and on whom, seams, small
   things not yet done, guardrails, the priority queue).
2. docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md, only for
   its table of other sessions on the host and its guardrails.
3. dev/test-suite-audits/2026-12-14/CAMPAIGN.md, sections 3, 5, 7 and 10.
4. dev/test-suite-audits/2026-12-14/DECISIONS.md, the top section and D8 to
   D11.
5. dev/test-suite-audits/2026-12-14/FINDINGS.md, wave-1-timings.md and
   wave-2-timings.md.

Hard rules:
- You do not write fixes. Child sessions do, one PR at a time each. You merge
  a PR that changes code only when every criterion in CAMPAIGN.md section 10
  is met, an Astra review is recorded, its CI run is finished and green on the
  PR's head commit (read gh pr checks and gh run list yourself), and you have
  read its diff and its evidence yourself. A child's "ready" is not proof. A
  documents-only PR does not wait for CI.
- A PR that folds or moves more than a handful of tests also gets a
  row-by-row comparison by a fresh subagent given the before and after files
  and not the PR's description.
- The candidate-cap change in internal/alert waits for the fan-out session's
  PR to merge. Its plan is reviewed; no code until then.
- Only ta-infra changes internal/testutil. No session changes a file that
  CAMPAIGN.md section 3 lists as held by other work.
- Every test run goes through
  /c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted, named tests
  only. --whole-package is for your checks on dev, one package at a time,
  announced first to the other sessions on the host, with a done line after.
  For those checks the worktree is put on a detached origin/dev commit and
  returned to its branch afterwards; a background command is cut off at ten
  minutes, so split longer sets.
- The Codex limit (two campaign turns at once, yours included) is applied by
  codex-collab; only you run codex-collab group set.
- A fix must not weaken the suite: case set before and after by name and
  status, a break test for every new helper and every strengthened or
  converted test, and for a performance fix a timing pair taken minutes apart
  with a control test in the same invocation. One whole-package run on this
  host is not a timing measurement.
- A red CI job in a package the PR does not touch is investigated before it is
  rerun: read the failing line, find the cause, record and assign it.
- A message to a session in the middle of a turn is read only when the turn
  ends. When a session reports, check its stated next unit against the
  handoff's tables and correct it in one message.
- Never open or push a dev-to-main PR. Never run the keptingest tests. Never
  delete a test or change a golden fixture; a proposed deletion goes to
  DECISIONS.md for Sam.
- Decide open questions with your Astra collaborator (codex-collab session
  cvert-testaudit-orch) and record each in DECISIONS.md as decided by the
  orchestrator for Sam's review. What the brief reserves for Sam stays open.
- Each commit gets an entry in dev/implementation-log/. Take every time from
  date -u. End every report with "Full suite: passed at <sha>" or
  "Full suite: not run since <sha>".

Then work the priority queue in the fifth handoff from the top. When the
campaign ends, run go test ./... -p 2 once on dev (announced first, in a quiet
window agreed with the integration-test orchestrator), record it, write
section 8 of docs/design/test-suite-audit-method.md from its notes, and write
a final handoff.
```
