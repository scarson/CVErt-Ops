# Handoff: test-suite audit, area store-data (fourth)

Fourth handoff of the `store-data` session of the 2026-12-14 test-suite audit. It supersedes `docs/handoffs/2026-12-14-test-audit-store-data-handoff-3.md` (a reading taken at 12:01 UTC), which is not edited.

Campaign rules (binding): `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`. Decisions: `dev/test-suite-audits/2026-12-14/DECISIONS.md`. Findings and closed units: `dev/test-suite-audits/2026-12-14/FINDINGS.md`. The orchestrator is the session "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`); it assigns units, merges PRs and decides scope.

## Headline state (observed 2026-12-14 20:26 UTC)

- `origin/dev` was at `c11efe56`. No PR from this session was open. This handoff goes in its own docs-only PR from branch `claude/test-audit-store-data-handoff-4`.
- PRs since the third handoff, all merged:

| PR | Unit | Merge commit |
|---|---|---|
| #444 | third handoff | `a011c2ee` |
| #448 | U-feed-4 server half: golden tests on testutil's per-feed golden servers | `89407a76` |
| #452 | U-feed-3: the nine redirect transports replaced by `testutil/reroute` | `b87ebd15` |
| #461 | feed tests replace the default logger through `testutil/defaultlog` | `35b6e194` |

  Earlier, all merged: #341, #356, #373, #375, #388, #399, #407, #414, #417, #424, #428, #429, #436, #441.
- Every unit's plan in `dev/plans/2026-12-14-*-plan.md` now shows its last phase ✅ SHIPPED with the merge commit (updated in this handoff's PR). Each unit's implementation-log entry is in `dev/implementation-log/2026-12-14T*Z-*.md`; each PR body lists its evidence.

## Decisions since the third handoff

Earlier decisions still stand and are recorded in the third handoff (`docs/handoffs/2026-12-14-test-audit-store-data-handoff-3.md`, "Decisions taken since the second handoff"): `internal/merge` keeps its own `mustIngest` (there the ingest is the behaviour under test), and `TestWithoutNVDAPIKey_DropsTheHeader` was removed with its transport once testutil's own test covered it.


- **U-store-6, the `check_below_test.go` part: closed as not worth doing** (orchestrator, recorded in FINDINGS.md). The two slow `CPERowsBelow` tests spend about 4.4 s on container start, 4.85 s on ingesting 5,374 CPE rows (135 merges), and 2 to 2.5 s on reads. A shared fixture needs ordered subtests or a general template helper, would save one ingest of CPU, and no wall time: the package's critical path is the corpus readers (about 18 s). The 1,000-merge activation test (the other part of U-store-6) is in a held file.
- **`TestParseNVDResponse` is serial** (#461): two subtests replace the default logger, which `defaultlog` refuses under a parallel test. Its other six subtests still run in parallel with each other; cost about 0.04 s.

## Seams with other sessions

- **`-trimpath` note for ta-infra** (from Astra's review of #448): `testutil`'s golden-server constructors and `SeedCorpus` find fixtures through `runtime.Caller` (`internal/testutil/seedcorpus.go:119-121`, `goldenfeedserver.go:98-100`), so under `go test -trimpath` the lookup could fail. CI and the campaign do not run tests with `-trimpath`. Passed to the orchestrator; whether infra acted on it was not checked.
- **Error text after #452**: when a round trip fails without a response, the error now names the upstream URL where the in-place copies named the test server (found by the orchestrator's independent check). No test asserts on that text.

## In flight

Nothing.

## Ready next

Finding IDs (SD-4, SD-6, SD-11 and so on) are defined in `dev/test-suite-audits/2026-12-14/inventory-internal-store.md` (section 7, "Findings").

Nothing is unblocked. What remains waits for the **fan-out work** to release the alert and notification store test files: `alert_rule_test.go`, `alert_event_expand_test.go`, `alert_event_activation_test.go`, `alert_event_suspension_test.go`, `alert_event_feed_test.go`, `notification_delivery_test.go`, `retention_test.go`, and `migrations/alert_events_feed_seq_test.go`. As of 20:26 UTC no open PR matched the fan-out work by title (`gh pr list --search "fan-out in:title"`), so its state is UNVERIFIED here; the orchestrator says when it lands. Then:

- the SD-4 discarded setup errors in `alert_rule_test.go` (`SetAlertRuleStatus`, `ResolveAlertEvent`, `SoftDeleteAlertRule`; lines 896, 934, 1153, 1157, 1223, 1385 at the inventory's commit) and `TestUpdateAlertRuleRun_WithError` (SD-11);
- SD-6's last helpers: the local `mustCreateAlertRule` (`alert_rule_test.go:21`), `setOrgSuspended` (`alert_event_suspension_test.go`) and `countPendingDeliveries` (`notification_delivery_test.go`) replaced by the `TestDB` methods from #413, then deleted;
- `ingestPatch` callers in the held files already go through `MustIngest` (#441), so nothing is needed there;
- U-store-6's activation test (needs a bulk builder; the orchestrator decides whether it is worth it).

Recorded for Sam, not started (orchestrator's decision): SD-55 (three EPSS stubs that always skip), five public store methods with no production caller, and the remaining untested store methods.

## Operational guardrails (all rounds)

- Runs only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go`, named tests, `--log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`; `--whole-package` only when the orchestrator asks.
- Never restart Docker; never touch the volume `cvert-check-ingest-pgdata`; area files only; only the infra session changes `internal/testutil`; no Claude agents except the toolsmith.
- CI on every PR to dev; merge only with every job green; watch with `gh pr checks <n> --watch` in the background; name the store shard of changed tests. Auto-fix is on for this session's PRs.
- Astra: `codex-collab send --name cvert-testaudit-store-data --message <file>`, briefs `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\store-data-turn-NNN.md`; turn 22 was the last, so the next is 023. Plan and diff may go in one round for a unit the orchestrator fully specifies.
- Commit a change before a break test mutates the same file (`git checkout --` restores the committed file). Check a plan's filename is free before writing it. Read a SHA back from git before recording it. Count occurrences, not lines (`grep -o … | wc -l`). Verify a claim another session makes about code before repeating it.
- Break tests that edit generated SQL or a fixture: restore with `git checkout --` and confirm `git status --short` is empty.
- For a log-loss defect: `test2json` attributes a parallel test's stray stderr lines to whichever test runs, so count a specific message across the whole run, not per test.
- Timing: alternate before and after runs with a database-only control test in each invocation. Every session on this host was paused from about 12:20 to 14:45 UTC; a run spanning that window means nothing as a timing.

## Continuation prompt

````
# Test audit store-data: held alert and notification store files

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 20:26 UTC. The world may have moved since — finding
   that it did is the normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed: still as described?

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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f  (clone https://github.com/scarson/CVErt-Ops)  origin/dev at c11efe56
   PR     #448, #452, #461 in scarson/CVErt-Ops — merged
   PR     the docs PR from branch claude/test-audit-store-data-handoff-4 (this handoff) — opened after this reading
   PR     (none) other open PR from this session
   other  fan-out work holding the alert/notification store test files — UNVERIFIED (no open PR matched by title at 20:26 UTC; the orchestrator tracks it)
   other  Codex session cvert-testaudit-store-data (codex-collab) — 22 turns, last OK

1. Read docs/handoffs/2026-12-14-test-audit-store-data-handoff-4.md, then
   dev/test-suite-audits/2026-12-14/CAMPAIGN.md (rules are binding).
2. Ask the orchestrator (local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52) whether
   the fan-out work has released the held store files. Start only what it
   names, with a plan, an Astra review (turn 023 next), runs through
   test-targeted with named tests, CI watched, and a ready line before the
   next unit. Touch no held file before it is released.
````
