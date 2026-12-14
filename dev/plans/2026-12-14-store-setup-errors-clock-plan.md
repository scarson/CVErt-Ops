# Store tests: checked setup errors and clock-independent timestamps: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, unit U-store-1 as the orchestrator scoped it: SD-4 in the files no other work holds, SD-5 and SD-7 of `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`. Left out: the SD-4 sites in `alert_rule_test.go` and `watchlist_test.go`, `TestUpdateAlertRuleRun_WithError` (SD-11) and `strPtr` (SD-6), all in files that other work holds.

**Goal:** Make four store tests (six setup calls) fail at the setup step that breaks instead of later or not at all (SD-4); make three timestamp-ordering assertions independent of the clock by backdating the baseline row instead of sleeping 10 ms (SD-5); run `TestSetStatementTimeout_CancelsSlowQuery` in parallel (SD-7). No production code changes, and no assertion is weakened.

**Architecture:** Test-only edits in `internal/store`. Each test gets its own database from `testutil.NewTestDB`, so a test may change its own rows with SQL through the superuser pool (`tdb.DB()`) to set up a state.

**Tech Stack:** Go 1.27, `testing`, `testify/require` where the file already uses it.

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.

## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 9, STATUS OK); two corrections applied (a past `runAfter` so the claim check is clock-independent; `SELECT DISTINCT` in the fix-first-seen break test) plus the corrected prediction for the `ClaimJob` break and smaller notes. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 2/3 phases shipped; phase 3 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before runs | ✅ Shipped | — (runs only) | `20261214T092859Z-store-u1-before` (8 cases) |
| 2 — Changes | ✅ Shipped | `fa86e572`, `1db5ae98`, `28571660` | 2026-12-14; `1db5ae98` and `28571660` add the recency check (see Deviations) |
| 3 — Verification and PR | 🚧 In progress | — | PR #399 (https://github.com/scarson/CVErt-Ops/pull/399), branch `claude/store-setup-errors-clock`; Astra PR review turns 10 and 11 applied |

### Deviations
- Task 2.2: the SCIM backdating is one helper, `backdateSCIMConfig` in `scim_config_test.go`, used by both SCIM tests; the `UpdateSCIMConfig` break test covers it.
- Task 2.2: `requireRecent` (two-sided since `28571660`) and the backdated CVE `date_first_seen` (`1db5ae98`), from the Astra PR review: a backdated baseline let an ordering check pass for a timestamp written from an old value. Three more break tests cover it (log entry).
- Task 2.2: the unchanged-rows check of `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` now labels each row by its own index (see Discoveries); not in the plan.

### Discoveries
- The unchanged-rows check of `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` printed the wrong key for its third row (the new `Debian:13` fix instead of `Ubuntu:24.04:LTS`), seen in the third break test's output. Fixed in `fa86e572`.

## Rules for every task

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` (this project keeps it under `dev/`), section 16 (discarded setup errors) and the sections on clock-dependent assertions.

These are changes to passing tests. The TDD step for each: the test stays green, and a break test in production SQL (`internal/store/generated/*.sql.go`) turns the changed assertion red; restore with `git checkout -- <file>`.

Runs go through `test-targeted go --cwd <worktree> --pkg ./internal/store --run <name>... --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data` with named tests only.

Do NOT change what any test asserts except to make it stricter, delete a test, or skip one. Do NOT touch held files: `alert_rule_test.go`, `watchlist_test.go`, `watchlist_replace_test.go`, `alert_event_expand_test.go`, `org_read_only_tx_test.go`, `alert_event_activation_test.go`, `alert_event_suspension_test.go`, `alert_event_feed_test.go`, `notification_delivery_test.go`, `retention_test.go`.

## Tests in scope

`TestListOrgGroups_ExcludesDeleted` (`group_test.go`), `TestHasPendingOrRunningJob_Succeeded`, `TestHasPendingOrRunningJob_Dead` (`jobs_test.go`), `TestListAllOrgs` (`org_tier_test.go`), `TestUpdateSCIMConfig`, `TestUpdateSCIMConfigToken` (`scim_config_test.go`), `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` (`cve_fix_first_seen_test.go`), `TestSetStatementTimeout_CancelsSlowQuery` (`timeout_test.go`). Names start with L, H, L, U, U, I, S: shards `Test: Store (J-Z)` for L, U, S and `Test: Store (A-I)` for H, I.

## Phase 1 — Before runs

**Execution Status:** ✅ SHIPPED (runs only, no commit) on 2026-12-14

Run the eight tests by name on the branch before any change, label `store-u1-before`. This is the case-set baseline and the before timing. SD-7 saves about 0.1 s, below the run-to-run spread on this host; the PR body reports the before and after runs anyway (plan review).

## Phase 2 — Changes

**Execution Status:** ✅ SHIPPED at `fa86e572`, `1db5ae98` and `28571660` on 2026-12-14

### Task 2.1 — Checked setup errors (SD-4)

- `group_test.go:513`: `if err := s.SoftDeleteGroup(ctx, org.ID, grp2.ID); err != nil { t.Fatalf("SoftDeleteGroup: %v", err) }`.
- `jobs_test.go:541-542` and `:564-565`: check `ClaimJob`'s error, and that it returned the job the test enqueued (`job == nil || job.ID != id` → `t.Fatalf`; the two tests enqueue one job each, so the claim must return it). Check `CompleteJob`'s and `FailJob`'s errors. `ClaimJob` returns `(*Job, error)` with field `ID` (`internal/store/jobs.go:34-51`).
- In the same two tests, pass a `runAfter` one hour in the past to `EnqueueJob` (today `nil`, which the query turns into `now()`): the claim requires `run_after <= now()` in another transaction, so with `nil` a backward clock step could make the new claim check fail (plan review; `generated/jobs.sql.go:26-28,80-83`).
- `org_tier_test.go:281`: check `UpdateOrgTier`'s error.

Use `t.Fatalf` with the method name, matching the surrounding checks in each file.

Break test: in `internal/store/generated/jobs.sql.go`, make the `ClaimJob` query match no row (add `AND false` to its `WHERE`). `ClaimJob` then returns `nil, nil` (`internal/store/jobs.go:39-41`), and `CompleteJob` and `FailJob` are `:exec` queries that return no error when no row matches. Expected: both `TestHasPendingOrRunningJob_Succeeded` and `_Dead` fail at the new claim check, naming the claim. Today `_Succeeded` passes under this break, because `CompleteJob` updates the job by ID whatever its status, and `_Dead` fails only at its final assertion (plan review; `generated/jobs.sql.go:65-72,110-128`). Restore with `git checkout --`.

### Task 2.2 — Clock-independent timestamps (SD-5)

- `TestUpdateSCIMConfig` and `TestUpdateSCIMConfigToken` (`scim_config_test.go`): delete the `time.Sleep(10 * time.Millisecond)`. After `CreateSCIMConfig`, set `created_at` and `updated_at` of the test's row one hour into the past: `UPDATE scim_configs SET created_at = created_at - interval '1 hour', updated_at = updated_at - interval '1 hour' WHERE org_id = $1` through `db.DB()`, and read the baseline back with `GetSCIMConfig` (require no error and a non-nil result). After the update or rotation, assert `cfg.UpdatedAt.After(baseline.UpdatedAt)`. It shows the update moved `updated_at`, which the current `After(created.CreatedAt)` does only with the sleep; together with the recency check added after review (Deviations), it is at least as strict as the current check. The `created` variable is then unused (`_, err :=`), and the `time` import too if nothing else uses it.
- `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` (`cve_fix_first_seen_test.go`): delete the sleep before the second insert. After the first insert and its checks, set `first_seen_at` of the CVE's rows one hour into the past (`UPDATE cve_fix_first_seen SET first_seen_at = first_seen_at - interval '1 hour' WHERE cve_id = $1`, through `tdb.DB()`; require that it affected exactly 3 rows), and read `first` again with `listFixes`. Remove the `time` import if nothing else uses it. The rest of the test stays: the three unchanged rows equal the backdated times, and the new fix's time is after `first[1]`. Update the comment above the second insert so it says why the times are backdated.

Break tests, each restored with `git checkout -- internal/store/generated/<file>`:
- `scim_config.sql.go`: remove `, updated_at = now()` from `UpdateSCIMConfig`. Expected: `TestUpdateSCIMConfig` fails at the `After` assertion.
- `cves.sql.go`: in `InsertCVEFixFirstSeen`, change `ON CONFLICT (cve_id, fix_key) DO NOTHING` to `DO UPDATE SET first_seen_at = now()` and `SELECT $1::text` to `SELECT DISTINCT $1::text`. The `DISTINCT` is needed only for the mutation: the first insert repeats one fix on purpose, and `DO UPDATE` on two rows with one key raises a cardinality error before the assertion under test (plan review). Expected: `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` fails at the unchanged-rows check (`cve_fix_first_seen_test.go:111-115`).

### Task 2.3 — Parallel (SD-7)

`timeout_test.go`: `t.Parallel()` as the first statement of `TestSetStatementTimeout_CancelsSlowQuery`. It uses its own database and transaction and sets a transaction-scoped timeout, so it shares nothing.

## Phase 3 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 09:38Z (branch `claude/store-setup-errors-clock`; steps 1-5 done)

1. After run of the eight tests, label `store-u1-after`; `test-targeted diff-cases`: SAME expected. Loop rows without `t.Run` in `TestInsertCVEFixFirstSeen_RecordsEachFixOnce` (the `first` validity loop and the three unchanged rows): state them before and after in the PR body.
2. `--race --count 3` once for the eight tests.
3. The break tests of Tasks 2.1 and 2.2, quoted in the PR body.
4. `golangci-lint run --allow-parallel-runners ./internal/store/...` clean.
5. Implementation-log entry; Astra review of the diff (at most three rounds).
6. PR to `dev`, title `test(store): check setup errors and make timestamp checks clock-independent`. Body: case set, break tests, race, lint, review, the held files left out, and the CI shards (section "Tests in scope"). Wait for CI with `gh pr checks <n> --watch` in the background; send the orchestrator the ready line with the CI result.
