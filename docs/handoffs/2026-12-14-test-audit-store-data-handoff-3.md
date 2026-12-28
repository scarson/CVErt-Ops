# Handoff: test-suite audit, area store-data (third)

Third handoff of the `store-data` session of the 2026-12-14 test-suite audit. It supersedes `docs/handoffs/2026-12-14-test-audit-store-data-handoff-2.md` (a reading taken at 11:09 UTC), which is not edited.

Campaign rules (binding): `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`. Decisions: `dev/test-suite-audits/2026-12-14/DECISIONS.md`. The orchestrator is the session "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`).

## Headline state (observed 2026-12-14 12:01 UTC)

- `origin/dev` was at `a9520168`. No PR from this session was open.
- PRs since the second handoff, all merged:

| PR | Unit | Merge commit |
|---|---|---|
| #429 | U-store-3, store part (MustCreateOrgMember, MustCreateAlertRule) | `da9790b6` |
| #436 | golden tests on NewFixtureClient (U-feed-4 client part, NVD part of SD-60, EPSS key transport) | `da034e41` |
| #441 | U-store-3, merge part: store setup ingest helpers on MustIngest | `a9520168` |

  Earlier: #341, #356, #373, #375, #388, #399, #407, #414, #417, #424, #428 (second handoff), all merged. PR #438 (infra, the exact caller-header check in `internal/testutil/fixturetransport_test.go` that #436's removal of the EPSS transport test depended on) merged as `e94590e0`.
- Each unit's plan is in `dev/plans/2026-12-14-*-plan.md`, its log entry in `dev/implementation-log/2026-12-14T*Z-*.md`, its evidence in the PR body.

## Decisions taken since the second handoff

- **MustIngest in `internal/merge`: not adopted** (orchestrator, about 11:40 UTC). `internal/merge` keeps its one `mustIngest`: there the ingest is the behaviour under test and `MustIngest` labels a failure "setup"; nothing is duplicated there since #388. `MustIngest` is used only in the store helpers where the ingest is setup (#441).
- **`TestWithoutNVDAPIKey_DropsTheHeader` removed** with the transport it tested (#436), on the orchestrator's instruction; testutil's tests cover the header removal, exact equality restored by #438.

## In flight

Nothing.

## Ready next

Nothing is unblocked. Every remaining unit waits on something outside this session:

- **Held store files** (`alert_rule_test.go`, `alert_event_expand_test.go`, `alert_event_activation_test.go`, `alert_event_suspension_test.go`, `alert_event_feed_test.go`, `notification_delivery_test.go`, `retention_test.go`, `migrations/alert_events_feed_seq_test.go`): wait for the fan-out PR to merge; the orchestrator says when. Then: their SD-4 sites (`alert_rule_test.go:896,934,1153,1157,1223,1385` at the inventory's commit), `TestUpdateAlertRuleRun_WithError` (SD-11), the local `mustCreateAlertRule`, `setOrgSuspended` and `countPendingDeliveries` moved to the `TestDB` helpers (SD-6), and U-store-6 (H-4).
- **U-feed-3** (one redirect transport for the eight adapter tests and `internal/ingest/handler_archive_test.go`, SD-56 and SD-43): waits for a leaf transport package (H-5). `NewFixtureClient` does not cover it: in-package adapter tests cannot import `internal/testutil` (import cycle through `seedcorpus.go`), and they need a transport that redirects every request and keeps credentials (`internal/feed/ghsa/adapter_test.go:1266-1294`).
- **U-feed-4, server part** (SD-57's full aim, sharing the fixture servers): waits for exported per-feed fixture-server constructors in testutil (H-7); the servers are inline in `internal/testutil/seedcorpus.go` (`fetchNVDGolden`, `fetchMITREGolden`, `fetchMSRCGolden`, `fetchRedHatGolden`) and in each golden test.
- **Recorded for Sam, not started** (orchestrator's decision): SD-55 (three EPSS stubs that always skip), five public store methods with no production caller, and the remaining untested store methods.

## Operational guardrails (carried from the second handoff, plus this round)

- Runs only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go`, named tests, `--log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`; `--whole-package` only when the orchestrator asks.
- Never restart Docker; never touch the volume `cvert-check-ingest-pgdata`; area files only; only the infra session changes `internal/testutil`; no Claude agents except the toolsmith.
- CI on every PR to dev; merge only with every job green; watch with `gh pr checks <n> --watch` in the background; name the store shard of changed tests.
- Astra: `codex-collab send --name cvert-testaudit-store-data`, briefs `store-data-turn-NNN.md`; turn 19 was the last, so the next is 020.
- **Commit before a break test that mutates the same file.** `git checkout -- <file>` restores the committed file; on #436 it reverted an uncommitted conversion, which had to be re-applied.
- **Check a plan's filename is free** (`ls dev/plans/<name>`) before writing it; #429's plan first overwrote #413's plan of the same name.
- Read a SHA back from git before recording it; count occurrences, not lines, before stating a number; verify a claim another session makes about code before repeating it (#417's "unchecked calls" were checked).
- Timing on this host: alternate before and after runs and include a database-only control test.

## Continuation prompt

````
# Test audit store-data: wait for unblocked units

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 12:01 UTC. The world may have moved since — finding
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f  (clone https://github.com/scarson/CVErt-Ops)  origin/dev at a9520168
   PR     #429, #436, #441 in scarson/CVErt-Ops — merged
   PR     (none) open from this session
   other  fan-out PR holding the alert/notification store test files — not merged, per the orchestrator
   other  helpers H-5 (leaf transport package) and H-7 (per-feed fixture servers) — not built
   other  Codex session cvert-testaudit-store-data (codex-collab) — 19 turns, last OK

1. Read docs/handoffs/2026-12-14-test-audit-store-data-handoff-3.md, then
   dev/test-suite-audits/2026-12-14/CAMPAIGN.md (rules are binding).
2. Ask the orchestrator (local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52) which of
   the blocked units, if any, is unblocked. Start only a unit it names, with a
   plan, an Astra review, runs through test-targeted with named tests, CI
   watched, and a ready line before the next. Touch no held file.
````
