# Handoff: test-suite audit, area store-data (second)

Second handoff of the `store-data` session of the 2026-12-14 test-suite audit. The first, `docs/handoffs/2026-12-14-test-audit-store-data-handoff.md`, is a reading taken at 08:16 UTC and is superseded by this one; it is not edited.

Campaign rules (binding): `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`. Decisions: `dev/test-suite-audits/2026-12-14/DECISIONS.md`. The orchestrator is the session "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`); it assigns units, merges PRs and decides scope while Sam is away.

## Headline state (observed 2026-12-14 11:09 UTC)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f`. `origin/dev` was at `c7f4e269`.
- PRs from this session, as observed:

| PR | Unit | State | Merge commit |
|---|---|---|---|
| #341 | inventory and findings | merged | (before this handoff) |
| #356 | U-store-5 + direct store tests | merged | `06c1b813` |
| #373 | SeedCorpus/GoldenPatch callers in parallel | merged | `40732f8b` |
| #375 | U-feed-1 | merged | `3dfe6334` |
| #388 | U-ingest-1 + U-merge-1 | merged | `db792d41` |
| #399 | U-store-1 | merged | `2e8fea11` |
| #407 | U-feed-2 | merged | `d20275cf` |
| #414 | U-store-2 (NewCorpusDB adoption) | merged | `2a6953e4` |
| #417 | rest of U-store-1 in the files #369 released | merged | `52907ccb` |
| #424 | SD-33 (OSV orders in one database) | open, CI green on every job | — |

Each unit's plan is in `dev/plans/2026-12-14-*-plan.md` and its implementation-log entry in `dev/implementation-log/2026-12-14T*Z-*.md`; the PR body of each lists its evidence (case set, break tests, timing, race, lint, Astra review).

## In flight

- **#424 (SD-33).** Open, CI green, handed to the orchestrator. If merged, nothing is left of it. If closed unmerged, confirm on `origin/dev` that `internal/merge/range_data_integration_test.go` still creates a database per order before redoing anything, and ask the orchestrator.

## Ready next (orchestrator's order, message of about 10:50 UTC)

**U-store-3**, now unblocked by #413 (`testutil.TestDB` helpers: `MustIngest`, `MustCreateOrgMember`, `MustCreateAlertRule`, `SetOrgSuspended`, `CountPendingDeliveries`, `ReadEncryptionSentinel`, all taking `testing.TB`, all on the superuser store). Scope, in files nobody else holds:

1. **SD-3, `MustCreateOrgMember`.** Counted at `c7f4e269` (`grep -nE '^\s*_ = [a-zA-Z]+\.CreateOrgMember\(' internal/store/*_test.go`): 36 discarded calls (`org_test.go` 14, `org_tx_test.go` 14, `org_tier_test.go` 5, `apikey_test.go` 2) and 67 hand-checked ones (`mfa_test.go` 29, `group_test.go` 12, `org_member_removal_test.go` 10, `store_test.go` 5, `org_tx_test.go` 4, `org_test.go` 3, `admin_list_test.go` 2, `scim_roles_test.go` 2). Keep a test's own call where it tests `CreateOrgMember` itself, or adds the same user twice: `CreateOrgMember` inserts with `ON CONFLICT DO NOTHING`, so an existing member keeps their role, and the helper would hide that. Evidence asked: case set SAME, lint, and a break showing a failed membership insert now fails a test where it was discarded before.
2. **SD-6, `MustCreateAlertRule`.** The local `mustCreateAlertRule` is defined in `alert_rule_test.go` (held by the fan-out work) and called from unheld `admin_list_test.go`, `alert_rule_channel_test.go`, `notification_channel_test.go`, `scheduled_report_test.go`. Before switching those callers, compare the local helper with the testutil one (the orchestrator describes it as "a draft rule matching critical severity"); switch only where the rule's shape does not matter to the test. `setOrgSuspended` and `countPendingDeliveries` are defined and used only in held files: leave them.
3. **SD-32 remainder, `MustIngest` in `internal/merge`.** `mustIngest` (`internal/merge/range_data_integration_test.go:17`) has 58 calls across five files (`late_binding_integration_test.go` 21, `fix_first_seen_integration_test.go` 13, `range_data_integration_test.go` 13, `match_inputs_integration_test.go` 6, `kev_fields_integration_test.go` 5). `ingestForReindex` (`reindex_integration_test.go:19`) returns hashes and is not a "merge or fail" copy. The store-side ingest helpers (`ingestPatch`, `ingestFixStatusPatch`, `ingestBareCVE`, `ingestGizmo`, `ingestOldGizmo`, and `ingestCVEs` in a held file) wrap more than a merge; adopt `MustIngest` inside them only where they are a plain merge-or-fail.

Recommended split: the store part (1 and 2) as one PR, the merge part (3) as another, one at a time.

## Deferred

- **Held store files**: `alert_rule_test.go`, `alert_event_expand_test.go`, `alert_event_activation_test.go`, `alert_event_suspension_test.go`, `alert_event_feed_test.go`, `notification_delivery_test.go`, `retention_test.go`, and `migrations/alert_events_feed_seq_test.go`, held by the fan-out work. Unblocked when the orchestrator says the fan-out PR has merged. U-store-6 (H-4) waits on the same.
- **U-feed-3 (H-5), U-feed-4 (H-7)**: wait for an exported fixture client and transport from the infra session (`local_cb332fa2-1c1e-440f-a9c1-b9a48c1f8199`), on its list after the store helpers. When it lands, `withoutNVDAPIKey` in `internal/feed/epss/golden_test.go` may be replaced by it (orchestrator's instruction).
- **SD-30**: its two tests stay on `SeedCorpus` (they test the pipeline that produces the corpus). Not to be done.
- **Recorded for Sam, not started** (orchestrator's decision): SD-55 (three EPSS stubs that always skip), five public store methods with no production caller, and the remaining untested store methods.

## Operational guardrails from this session

- Runs only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go`, named tests, `--log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`. `--whole-package` only when the orchestrator asks (U-feed-2's before runs broke this once, recorded in #407).
- Never restart Docker; never touch the volume `cvert-check-ingest-pgdata`; change only files in the area; only the infra session changes `internal/testutil`; start no Claude agents except the toolsmith.
- CI runs on every PR to dev (#355). A PR that changes Go or web code merges only with every job green. Watch with `gh pr checks <n> --watch` as a background command; send the ready line with the result; name the store shard (`^Test[A-I]` or `^Test[J-Z]`) of each changed test.
- Astra: `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab send --name cvert-testaudit-store-data --message <file>`. Briefs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\store-data-turn-NNN.md`; turn 16 was the last, so the next is 017. Briefs: read-only, no DB-backed `go test`, no docker, cite file:line, worded as correctness review.
- Timing on this host: other sessions' runs change a package's time by up to a factor of two. Alternate before and after runs (before from a detached worktree at the base commit) and include a database-only control test in each invocation.
- Never write a commit SHA into a record before reading it back from git (`git rev-parse --short HEAD`); a guessed SHA reached the #407 records once and was corrected.
- `grep -c` counts lines, not calls; count occurrences (`grep -o … | wc -l`) before stating a number.
- Break tests on generated SQL: `internal/store/generated/*.sql.go`; restore with `git checkout --`. When a mutation needs two edits (an unbalanced brace once broke the build), check `git diff` before the run.
- `material_hash` order independence is enforced in several layers (sorted source read, `collapseSources`, `unionPackages`, the hash's own sort); a break test for order dependence must inject it after them (SD-33 log entry).

## Continuation prompt

````
# Test audit store-data: U-store-3 (TestDB helper adoption)

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 11:09 UTC. The world may have moved since — finding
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f  (clone https://github.com/scarson/CVErt-Ops)  origin/dev at c7f4e269
   PR     #424 in scarson/CVErt-Ops (SD-33) — open, CI green on every job
   PR     #417, #414, #407, #399, #388, #375, #373 in scarson/CVErt-Ops — merged
   PR     #413 in scarson/CVErt-Ops (testutil TestDB helpers) — merged as 7437522b
   other  held internal/store files (fan-out work) — still held, per the orchestrator at ~10:50 UTC
   other  Codex session cvert-testaudit-store-data (codex-collab) — 16 turns, last OK

1. Read docs/handoffs/2026-12-14-test-audit-store-data-handoff-2.md, then
   dev/test-suite-audits/2026-12-14/CAMPAIGN.md (rules are binding).
2. If #424 is open, wait for the orchestrator; if merged, nothing is left of it;
   if closed unmerged, check internal/merge/range_data_integration_test.go on
   origin/dev and ask the orchestrator.
3. U-store-3 per the handoff's "Ready next": first the store part (SD-3
   MustCreateOrgMember, SD-6 MustCreateAlertRule for unheld callers) as one PR,
   then the merge part (MustIngest) as another. Each with a plan, an Astra
   review, runs through test-targeted with named tests, CI watched, and a ready
   line to the orchestrator (local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52)
   before the next. Touch no held file.
````
