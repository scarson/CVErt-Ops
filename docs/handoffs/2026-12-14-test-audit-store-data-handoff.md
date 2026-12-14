# Handoff: test-suite audit, `store-data` area (store, merge, ingest, feeds)

Written 2026-12-14 by the `store-data` child session ("ta-store-data", session `local_` id given by the orchestrator's linked-sessions note) of the 2026-12-14 test-suite audit, at Sam's request before his overnight break. Campaign rules: `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (on `dev`); orchestrator session: "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`), worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`.

## Headline state (observed 2026-12-14 08:15-08:16 UTC)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f` was on branch `claude/feed-tests-real-rate-limits`, work tip `1376c068` (U-feed-1 work `16bf5d9d`, a merge of `origin/dev`, and the #356 plan-record commit), with this handoff doc committed on top and the branch pushed, working tree clean.
- PR #341 (inventory and findings) was merged.
- PR #356 (U-store-5 plus the nine direct store tests) was merged at `06c1b813` (2026-12-14 08:06:58 UTC).
- U-feed-1 had no PR yet: branch `claude/feed-tests-real-rate-limits` held the work (`16bf5d9d`), tested and linted, Astra PR review not yet run.
- Open PRs to `dev` touching other areas: #361, #355, #344, #108 (none in this area's files).

## What shipped

| PR / commit | What | Record |
|---|---|---|
| #341 (merged) | Inventory and findings for the area: SD-1 to SD-60, helper requests H-1 to H-7, fix units in waves | `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`, `-merge.md`, `-ingest.md`, `-feed.md`, `inventory-store-data-small.md` |
| #356 (merged `06c1b813`) | U-store-5 (two tenant-isolation tests that could not fail, AI/channel/MFA read-backs) plus direct tests for nine store methods | plan `dev/plans/2026-12-14-store-direct-tests-paginated-lockout-plan.md` (banners record the merge), log `dev/implementation-log/2026-12-14T0750Z-…` |
| `16bf5d9d` on `claude/feed-tests-real-rate-limits` (not yet a PR) | U-feed-1: redhat/msrc golden tests use `NewUnlimited` from new `export_test.go` files; limiter pin tests for redhat, msrc, ghsa; msrc/ghsa unit tests unlimited; EPSS lock-wait check scoped to database and key, three EPSS DB tests parallel, NVD key dropped from `seedNVDForEPSS` | plan `dev/plans/2026-12-14-feed-tests-real-rate-limits-plan.md` (banners still ⬜, see below), log `dev/implementation-log/2026-12-14T0817Z-feed-tests-without-real-rate-limit-waits.md` |

U-feed-1 measurements (whole package via `test-targeted`, before/after minutes apart): redhat 5.29 → 0.32 s, msrc 4.22 → 0.26 s, ghsa 1.21 → 0.32 s, epss 16.81 → 15.63 s (container start varied 7.7 → 10.6 s; excluding it 6.5 → 3.9 s). Case diffs: only the three pin tests added. Break tests: the three limiter intervals and the EPSS batch lock (`internal/feed/epss/adapter.go:375-377`), all red, all restored. Logs: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\*ufeed1*`. Lint: 0 issues.

## In flight: U-feed-1, remaining steps

1. Update the plan's Execution Status banners (all still ⬜ although the work is committed): phases 1 to 3 shipped at `16bf5d9d`; deviation: before timings were taken during the plan review (measurement only).
2. **Open item for its review — ambient credentials.** `seedNVDForEPSS` (`internal/feed/epss/golden_test.go`) no longer sets `NVD_API_KEY`, so a developer's real key, if set, is read by `nvd.New` and sent in the `apiKey` header to the local fixture server. The `infra` session's merged change to `SeedCorpus` (`dev/plans/2026-12-14-seedcorpus-without-setenv.md`, `internal/testutil/fixturetransport.go`) strips `apiKey` and `Authorization` and refuses other hosts for the same reason. Decide with Astra: strip the header in `seedNVDForEPSS`'s client (a small wrapping transport), or switch the seeding to testutil's golden NVD patches if an exported way exists. Do not restore `t.Setenv`.
3. Astra PR review (`codex-collab send --name cvert-testaudit-store-data`; the tool now takes its own slot, `SLOT_WAIT:` line first, `STATUS: SLOT_TIMEOUT` means run again), at most three rounds.
4. PR to `dev`, title `test(feed): skip real rate-limit waits in feed tests; run EPSS DB tests in parallel`, body per CAMPAIGN.md section 10 (runner lines, case diffs, break tests, timings, lint, review). Hand the ready PR to the orchestrator before the next unit.

## Ready next (orchestrator's order, message of 2026-12-14 ~07:45 UTC)

3. U-ingest-1 (SD-40, SD-41, SD-42) with U-merge-1 (SD-32 in-package part, SD-35); may share one plan and review. The six `version_ranges` tests without NVD and SD-33 may join (SD-33 needs unique source IDs per permutation, not only CVE IDs).
4. U-store-1 without `alert_rule_test.go` and without the three watchlist files (contract follow-up PR holds them): SD-4 in unheld files, SD-5 (backdate baselines, keep `After`), SD-7.
6. U-feed-2 (SD-58).

Deferred until a helper or another PR lands (each unit's dependency is in its inventory file, section 8):
- U-store-2 / U-merge-2 / parallel corpus readers: the orchestrator said it would say when the `t.Setenv` removal merged. Observed on `dev` at 08:16 UTC: `internal/testutil/seedcorpus.go` no longer calls `t.Setenv` (infra plan `dev/plans/2026-12-14-seedcorpus-without-setenv.md`). Confirm with the orchestrator before starting; then making the merge corpus tests, the six NVD `version_ranges` tests, `TestApply_GoldenFiles` (done in U-feed-1) and the store corpus readers parallel is a small unit; the store readers move to `NewCorpusDB` when infra adds it.
- U-store-3 (H-2, H-3), U-store-6 (H-4), U-feed-3 (H-5), U-feed-4 (H-7): wait for those helpers on `origin/dev`.
- The two expand tests of SD-11 (`alert_event_expand_test.go`): #335 released it at 08:02 UTC, but check CAMPAIGN.md section 3 for the fan-out work's hold first. `TestUpdateAlertRuleRun_WithError` waits for `alert_rule_test.go`.

For Sam (recorded by the orchestrator in DECISIONS.md, not started): SD-55 three always-skipping EPSS stubs; five public store methods with no production caller (SD-8); the remaining untested store methods.

## Guardrails learned this session

- Runs only through `test-targeted`, named tests; `--whole-package` only when the orchestrator asks (it asked for per-package before/after timing in U-feed-1).
- `t.Fatalf` in a test file edit: the Edit tool's formatter hook adds imports; a bash-written edit does not (add them by hand, then `go vet`).
- Break tests on sqlc queries: edit the SQL string in `internal/store/generated/*.sql.go`; change an operator rather than removing a parameter (an unused `$n` stays untyped). Migration edits reach tests through the embedded template.
- DB constraints met in setup: `notification_deliveries_last_error_pair`, `users_single_site_admin`.
- `rm -r` on a variable path is blocked by a safety check; use `"${D:?}"/"${S:?}"` or a literal path. (The `mkdir` slot protocol is retired; `codex-collab` enforces the limit.)
- The plan-review gate of `writing-plans-enhanced` (`plan-review-cycle`) would start Claude subagents, which the campaign forbids; Astra does the plan review and the plan records that.

## Adversarial review of this handoff

- Round 1, naive fresh agent: added the orchestrator id, worktree path, and the codex-collab call; 3 findings applied.
- Round 2, recency bias: added the U-feed-1 ambient-credential item and the infra `SeedCorpus` change found minutes before writing; 2 applied.
- Round 3, seams: #356 merged while U-feed-1 was in progress; the plan banner of #356 was updated on the U-feed-1 branch (it lands with that PR); the U-feed-1 branch has `origin/dev` merged in; 2 applied.
- Round 4, guardrails: listed above; 1 applied (slot protocol retired).
- Round 5, loss-averse: the local commits were not pushed; committed this doc and pushed the branch; 1 applied.
- Round 6, test-weakening auditor (this session changed many tests): checked that every change recorded in the shipped plans adds assertions or removes waits only, and that the U-feed-1 golden change keeps assertions and adds pins; 0 findings.
- Final full pass: 0 findings.

## Continuation prompt

```
# Test audit store-data: finish U-feed-1, then next units

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 08:16 UTC, except where an entry below says otherwise.
   The world may have moved since — finding that it did is the normal case, not
   an anomaly.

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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-store-data-86fe3f  (clone https://github.com/scarson/CVErt-Ops)  branch claude/feed-tests-real-rate-limits  work tip 1376c068 with this handoff doc committed on top — clean, pushed
   PR     #356 in scarson/CVErt-Ops — merged at 06c1b813
   PR     #341 in scarson/CVErt-Ops — merged
   PR     (none yet) for branch claude/feed-tests-real-rate-limits — not opened
   file   internal/testutil/seedcorpus.go on origin/dev — no t.Setenv (infra's change merged)
   other  Codex session cvert-testaudit-store-data (codex-collab) — 5 turns, last OK

1. Read docs/handoffs/2026-12-14-test-audit-store-data-handoff.md, then
   dev/test-suite-audits/2026-12-14/CAMPAIGN.md (rules are binding), then the
   plan dev/plans/2026-12-14-feed-tests-real-rate-limits-plan.md.
2. Finish U-feed-1: if a PR for claude/feed-tests-real-rate-limits already
   exists and merged, skip to step 3. If open, continue its review. If closed
   unmerged, confirm on origin/dev whether its changes landed another way
   before redoing anything, and ask the orchestrator. If none:
   update the plan's Execution Status banners; resolve the
   ambient NVD_API_KEY item in seedNVDForEPSS (handoff "In flight" item 2,
   without restoring t.Setenv); run the Astra PR review with
   codex-collab send --name cvert-testaudit-store-data; open the PR to dev
   per CAMPAIGN.md section 10; report the PR to the orchestrator
   (local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52) by ending your turn.
3. Then the next unit in the handoff's "Ready next" list, one PR at a time,
   each with a plan (writing-plans-enhanced, reviewed by Astra), runs only
   through test-targeted with named tests, and a ready PR handed to the
   orchestrator before starting the next.
```
