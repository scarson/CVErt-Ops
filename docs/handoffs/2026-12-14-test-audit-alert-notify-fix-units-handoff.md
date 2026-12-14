# Handoff: test-suite audit, alert-notify area fix units (2026-12-14)

The session "Test audit: alert, notify, workers, small packages" (`ta-alert-notify`) is a child of the orchestrator session "Test suite audit and performance plan" (session id `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`). It owns the `alert-notify` area of the 2026-12-14 test-suite audit and does its fix units one PR at a time; the orchestrator merges them.

Binding rules: `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (live copy in the orchestrator's worktree), decisions in `DECISIONS.md` beside it. Findings and fix units: the `inventory-*.md` files of this area in that directory. Plans: `dev/plans/2026-12-14-test-audit-alert-corpus.md` (done) and `dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md` (Phases 1-4; its Execution Status table is the authoritative unit status).

## Headline state (observed 2026-12-14 08:15 UTC)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-alert-notify-17051d` was on branch `claude/test-audit-small`.
- `origin/dev` tip was `49caa068` (merge of PR #353, ta-infra's SeedCorpus parallel change).
- PRs of this session: #330 (inventory), #345 (U-alert-corpus), #350 (U-cmd-memlimit, merged at `16a78dca`), #359 (U-worker, merged at `c9bdcb69`) were merged; **#362 (U-check, branch `claude/test-audit-check-parallel`, tip `6fcc8853`) was open**.
- Branch `claude/test-audit-small`: WIP commit `be190496` (retention and audit edits, compiled with `go vet`, **not yet run**), then a merge of `origin/dev`, then the plan-status and handoff commit. It is pushed by the handoff commit.
- Codex collaborator: `codex-collab` session `cvert-testaudit-alert-notify` (gpt-6.3-astra, high), 7 turns, last OK; no turn was running.

## What shipped

| Unit | PR | Result |
|---|---|---|
| Inventory and findings | #330 | seven inventory files |
| U-alert-corpus (AN-1 partly, AN-9) | #345 | three alert tests off `SeedCorpus` onto targeted merges with negative controls, parallel; six-test package run 80.1 s to 42.8 s. `TestProductMatch_SeededCorpus` deliberately left on the corpus |
| U-cmd-memlimit (AN-41) | #350 | automemlimit import in `cmd/cvert-ops/memlimit_linux.go`; the GOMEMLIMIT ERROR line is gone from Windows test output |
| U-worker (AN-30, 31, 32) | #359 | seven pool tests in `synctest` bubbles; 10.08 s to 0.39 s; stale-recovery tests now reach `RecoverStaleJobs` |
| U-check (AN-14, 15, 16) | #362, open | property tests split into parallel subtests; 6.63 s to 4.28 s, with `-race` 83.35 s to 37.74 s |

Each PR body carries the runner logs, case diffs and a break table (the format the orchestrator asked to keep).

## In flight: U-small (plan Phase 4)

On `claude/test-audit-small`:

- **Done in `be190496`, not run yet:** `internal/retention/runner_log_test.go` (new: `newTestRunner` gives each Runner a JSON log buffer and fails the test on any unnamed WARN/ERROR record at cleanup; `globalTables`, `loggedTables`); all 13 `slog.Default()` sites replaced; `TestRunner_MaxRuntime` asserts a max-runtime warning for every global table; `TestRunner_ErrorIsolation` asserts one cleanup error for `cve_raw_payloads`; `TestRunnerRun_ReturnsCancelledContextError` asserts the nine context-cancelled warnings in table order. `internal/audit/writer_test.go` `TestWriter_NonBlocking` rewritten: lock `audit_log`, `Log` must return within 10 s while the insert waits (`WaitForLockWait`), drop the table, commit, `Flush`, assert one ERROR "audit log insert" record and nothing else.
- **Not started:** Task 4.1 (`cmd/cvert-ops/auto_migrate_test.go`, `TestAutoMigrate_InvalidURL_ReturnsError` to a closed local port, also assert the error mentions `ping`); Task 4.3 (`internal/secure/ratelimit_test.go` `TestEventRateLimiter_TTLEviction` in `synctest`, assert 1,000 buckets before and 0 after); Task 4.4 (`internal/ai/quota_test.go` `TestResolveLimit_TierDefault`, `t.Run(fmt.Sprintf("tier=%q", tt.tier))`, parallel).
- **Then:** run every changed test per package through the runner (before = the orchestrator's baseline logs, recorded as a deviation in the plan); `--count 3 --race` for audit and secure; the four breaks in plan Task 4.5; lint; implementation-log entry; Astra PR review; PR; report to the orchestrator.
- **Risk to check first:** `TestRunner_MaxRuntime`'s "every global table" assertion assumes each table's first deadline check is strictly after `start` (monotonic clock). If it fails on a table, narrow to the tables that did stop and say why, rather than weakening silently. `TestRunner_AllTables` and others now fail on any WARN they emit; if one emits a legitimate warning, name it in that test's `newTestRunner` call.

## Queue after U-small (orchestrator's order)

1. **Corpus tests to parallel (follow-up the orchestrator said goes ahead of the current unit once ta-infra's `t.Setenv` removal is on dev).** As of 08:15 UTC `internal/testutil/seedcorpus.go` on `origin/dev` had no `Setenv` (PR #353). So `TestKEVFields_SeededCorpus`, `TestProductMatch_SeededCorpus`, `TestDryRunLookback_SeededCorpus`, `TestProductMatch_CandidateFormEqualsRangeForm`, `TestProductMatch_AcceptanceCNAThenNVD`, `TestEvaluatorRealtime_CPEWatchlistMatchesRunningOnPlatforms` can call `t.Parallel()` (and their "Not parallel: the NVD golden fixtures set an environment variable" comments go). `TestProductMatch_SameAnswerOnEveryPath` and `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` live in or depend on claimed files: check `CAMPAIGN.md` section 3 first. The orchestrator may already have messaged about this; check before starting.
2. **U-secure-logs (AN-50, decided: no production change):** `testutil.CaptureDefaultLog` in the already-serial `internal/secure/writer_test.go` tests, stop the writer before reading, assert reasons and event attributes, reject unexpected errors, no exact-990 timing assertion. `TestEventWriter_BoundedConcurrency` reads `runtime.NumGoroutine()` and stays serial. Files: `writer_test.go`, `syslog_test.go`.
3. **U-dsl-tables (AN-10, 11, 12, 13):** last. Every old top-level name becomes a subtest name; a rename map for `test-targeted diff-cases --rename-map`; no golden rewrite unless shown line by line. Includes moving `internal/alert/postfilter_test.go` cases into the dsl table (AN-13).

## Held, with the unblock condition

- **U-alert-cap (AN-2, AN-4):** approved on Astra's conditions (read them in `DECISIONS.md`, "Production changes: Astra's answer and what was decided", before planning). Held until the fan-out-per-event work (branch `claude/alert-fanout-on-event`; see `docs/handoffs/2026-12-14-alert-fanout-implementation-handoff.md`) has merged to dev and the orchestrator says so. Must show `go vet -tags keptingest ./internal/alert` compiles (never run those tests).
- **U-alert-seeding, U-notify-clients, U-notify-logs:** held on the same fan-out merge (they touch claimed files). U-notify-logs' dispatcher part is decided: no logger on `Dispatcher`; capture the fallback warning serially where a test means it, seed a real CVE where its absence is incidental. (U-notify-smtp was moved ahead with the fan-out session's agreement and shipped as PR #372.)
- **Trailing colon in the SMTP dial assertions** (Astra, PR #380 review; deferred by the orchestrator, 2026-12-14 09:06 UTC). `closedPort` returns port 1, so `"dial tcp 127.0.0.1:"+port` also matches port 10 or 1234. Add the trailing colon at `internal/notify/worker_test.go:572,1211` and `resolution_test.go:293` (line numbers at `51b98ff5`). This is a precision gain, not a correctness fix. It is held with the notify units above, on the same fan-out merge.
- **U-alert-cap plan:** reviewed in 4 Astra rounds and committed on branch `claude/test-audit-alert-cap` (`6b165405`, plan only). It records the orchestrator's rulings on page crossing and the whole-package run.
- **U-alert-template:** needs ta-infra's seeded corpus template (`NewCorpusDB`, helper request H1) on `origin/dev`.
- **U-notify-mail (AN-25):** needs a shared Inbucket helper (H3).
- **AN-33 (logger on `worker.Pool`):** left for Sam; do not start.
- **Exported dry-run timeout for the API test:** decided no.

## Operational guardrails from this session

- **Runs:** only `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> --run <name>... --label <x> --log-dir 'C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify'`, named tests only, one line in the Bash tool. Never `go test` directly, never `--whole-package`, never `--tags keptingest`.
- **Codex turns:** `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-slot-send --slots-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots --holder cvert-testaudit-alert-notify -- /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab send --name cvert-testaudit-alert-notify --message <file>`, run with `run_in_background: true` (not `&`, which gives no completion notice). Briefs go in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\alert-notify-msg-NNN.md` (next is 008). Tell Astra "read-only, `git show <sha>` only": the cwd is shared and switches branches.
- **Break tests:** commit the work first, then break production code, run the one test, `git checkout -- <file>`. Restoring with checkout before committing destroys uncommitted work.
- **Editing CRLF files:** the Edit tool handles them; Python edits must normalise `\r\n` and write it back. A PostToolUse formatter (goimports) rewrites Go files after each Edit, adding and deduplicating imports.
- **Toolsmith rule:** do not write reusable helper scripts; ask the toolsmith agent. One-off edit scripts in the scratchpad are fine.
- **Reports:** to the orchestrator by `SendMessage` to `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, one PR at a time, then go on to the next unit.
- **PR body format:** what changed (table), evidence table of runner logs, case diff, break table with the quoted red line per break, lint, review, `Full suite: not run since <sha>`.

## Adversarial review of this handoff

- **Round 1, naive fresh agent (2 findings applied):** added the orchestrator's session id and where the authoritative unit status lives (the plan's table).
- **Round 2, recency bias (2):** added the decided-but-held items from the orchestrator's mid-session message (Dispatcher logger no, dry-run timeout no) and the INFRA-21 race numbers.
- **Round 3, seams (2):** the Setenv removal landed (PR #353) while the corpus-parallel follow-up waits on the orchestrator's word; the U-small branch merged `origin/dev` on top of the WIP commit.
- **Round 4, operational guardrails (1):** the `&` versus `run_in_background` lesson (one review turn gave no completion notice).
- **Round 5, loss-averse (1):** the MaxRuntime timing assumption in the unrun retention edits.
- **Round 6, campaign-coordination auditor (claimed files and approvals) (1):** listed which queued items touch claimed files and which approvals have conditions recorded in `DECISIONS.md`, so a successor does not start a held unit.
- **Final full pass:** no further findings.

## Continuation prompt

````
# Test audit alert-notify: finish U-small, then the queue

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 08:15 UTC. The world may have moved since — finding
   that it did is the normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out in the worktree, is the working
     tree clean, what is the tip, are the named branches on origin?
   - For each PR listed: open, merged, or closed-unmerged; merged as what commit?
   - Has the orchestrator sent messages since (corpus-parallel follow-up,
     fan-out merge, new assignments)?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win — confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here — decisions, rationale, seams, deferral conditions — still stands.
   State having moved usually means work described as pending has already
   landed; that is not a reason to redo it. If it moved in a way this document
   does not account for — unfamiliar commits, a force-push, someone else's work
   in flight — stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-alert-notify-17051d  (github.com/scarson/CVErt-Ops)  branch claude/test-audit-small  — WIP be190496 + merge of origin/dev + plan/handoff commit, pushed
   branch origin/dev  tip 49caa068 (merge of PR #353)
   PR     #362 scarson/CVErt-Ops  (U-check, claude/test-audit-check-parallel, tip 6fcc8853)  — open
   PR     #359, #350, #345, #330 scarson/CVErt-Ops  — merged (#359 at c9bdcb69, #350 at 16a78dca)
   codex  codex-collab session cvert-testaudit-alert-notify  — 7 turns, last OK, none running
   worktrees  no other worktrees created by this session

1. Read docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff.md
   (on branch claude/test-audit-small, or dev once merged), then the live
   CAMPAIGN.md and DECISIONS.md in
   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3\dev\test-suite-audits\2026-12-14\,
   then Phase 4 of dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md.

2. If #362 was merged, nothing to do for U-check. If it is still open, leave it
   for the orchestrator. If it was closed unmerged, read why before changing
   anything.

3. Finish U-small on claude/test-audit-small: run the retention and audit tests
   already edited in be190496 through the runner, fix what fails without
   weakening assertions (see the MaxRuntime risk in the handoff), then do
   Tasks 4.1, 4.3 and 4.4, the Task 4.5 breaks, lint, an implementation-log
   entry, an Astra PR review through codex-slot-send, and a PR to dev. The
   branch also carries the plan-status and handoff commit; say so in the PR.
   Report the PR to the orchestrator (SendMessage to
   local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52).

4. Then, in this order unless the orchestrator says otherwise: the
   corpus-tests-to-parallel follow-up (t.Setenv was already gone from
   internal/testutil/seedcorpus.go on dev at 08:15 UTC), U-secure-logs,
   U-dsl-tables. Everything in the handoff's "Held" section stays held until
   its condition holds.
````
