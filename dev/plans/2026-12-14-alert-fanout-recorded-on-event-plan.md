# Alert fan-out recorded on the event: implementation plan

> **For Claude:** execute with `superpowers:subagent-driven-development` (Sam's choice for this series): one implementer subagent per task, in order, then a spec review and a code-quality review of each task before the next starts.

**Goal:** store each fire's delivery payload on its alert event, and make the evaluator's fan-out and orphan recovery claim that payload in the transaction that writes the deliveries. A fire is then enqueued at most once per channel, with the content it fired with, whoever runs the fan-out.

**Architecture:** this plan implements `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md` (approved by Sam on 2026-12-14), which is authoritative. Each task cites the design section it implements; where this plan and the design disagree, the design wins and the implementer stops and reports. The changes:
- a nullable `alert_events.fanout_payload` column;
- the event writers store the payload and, in the same statement, retire payloads a fire at the CVE's current `material_hash` supersedes;
- `FanOutAlertEvent` claims a payload and writes every channel's delivery in one transaction;
- recovery traverses events whose payload is still owed, with a cursor;
- the merge rename and retention respect the payload.

**Tech stack:** Go 1.27, PostgreSQL 18, sqlc v1.30 (`internal/store/queries` → `internal/store/generated`), golang-migrate (multi-statement, `migrations/`), testcontainers (`internal/testutil`).

Date: 2026-12-14. Branch `claude/alert-fanout-on-event` (worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\blissful-spence-dd6c1a`). It builds on scarson/CVErt-Ops#320 (atomic alert event recording, merged) and scarson/CVErt-Ops#324 (suspension decided at the event write, merged). The PR goes to `dev`. Never rebase or force-push. To bring in `dev`, `git merge origin/dev`.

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

**Plan review:** ⚠️ TERMINATED-FOR-EXECUTION 2026-12-14 — 5 rounds (1 self-review, 4 codex gpt-6.3-astra), 5 verify-first flags annotated in place; the round-4 repairs were not re-reviewed (Sam's 4-round cap; closure per the coordinator's instruction)
**Overall:** 🚧 All ten phases implemented on branch `claude/alert-fanout-impl-7f13e9`, claimed 2026-12-14T07:49Z. The review findings left open on 2026-12-14 are settled (see Deviations, 2026-12-22). A draft PR to `dev` is open (scarson/CVErt-Ops#540). Remaining: independent review, the full suite in CI, and the merge.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Migration | ✅ Shipped 2026-12-14 | `8c55d7e2` (log `7207ca2a`) | — |
| 2 — Snapshot type in the store | ✅ Shipped 2026-12-14 | `e5845f56` (log `76cf60ce`) | — |
| 3 — Writers store the payload | ✅ Shipped 2026-12-14 | `89990c1f`, `705820cd`, review fixes `a30f7711` (log `1ce16c04`) | — |
| 4 — Supersession | ✅ Shipped 2026-12-14 | `0eb7804c`, review fixes `1a2395e3` (log `c81a3030`) | scenario 6(a) deviation, see Deviations |
| 5 — `FanOutAlertEvent` | ✅ Shipped 2026-12-14 | `588f8d99`, review fixes `be89360c` (log `bcc02caf`) | — |
| 6 — Retention keeps owed events | ✅ Shipped 2026-12-14 | `36c9c1c8` (log `e2d274f4`) | — |
| 7 — Merge rename | ✅ Shipped 2026-12-14 | `3f096434`, review fixes `5d9f25f9` (log `dfb23402`) | added tests, see Deviations |
| 8 — Fan-out and recovery claim the payload | ✅ Shipped 2026-12-14 | `f49521a8`, `b91199ac`, `a18a444f`, `4fe93de2`, `7df6558f`, `6642dc7c`, `955102a1`, `3a0be84b` (logs `36b70c13`, `3fc37d97`, `70c9ba55`) | split in three parts, see Deviations |
| 9 — Recovery traversal | ✅ Shipped 2026-12-14 | `56a51842`, review fixes `cd10078c` (log `1279f312`) | — |
| 10 — Docs | ✅ Shipped 2026-12-14 | `c20fb0e4` (log `2f74ae78`) | — |

### Deviations
- Task 4, scenario 6(a): its second mutation also fails the P_A assertion, so "fails only the P_M assertion" was dropped (coordinator's decision, 2026-12-14). Detail at the flag in Task 4, scenario 6(a).
- Task 7: tests added beyond the plan, on the coordinator's instruction, to cover every rename case the design names: a moved event whose payload is already null, a resolved source with a leftover payload moving onto no canonical event (rewritten) and onto an open other-hash event (retired), and the same-hash collision under an EPSS-only rule (`TestLateBinding_ResolvedSourceLeftoverMoves`, `TestLateBinding_SameHashCollisionEPSSOnlyRuleLeavesNothingOwed`, `internal/alert/late_binding_test.go`).
- Task 8: executed in three reviewed parts: production change and adapted tests (`f49521a8`), new store and alert tests (`a18a444f`, `4fe93de2`), new notify tests (`6642dc7c`, `955102a1`). `TestEvaluate_EventStoresCandidateSnapshot`, not in the adaptation list, now uses the recording dispatcher, because the real `Fanout` claims the payload it reads. `TestRecovery_SupersededWithInvertedTransactionOrder` adds an ordering lock: a test transaction queued on the feed lock between writers A and B, committed after the suspension returns, so the suspension commits before B reads the org (test code only). `TestFanout_BuildSnapshot_FullCVEData` became `TestFanout_SendsStoredPayload`, and `TestFanoutResolution_FullCVESnapshot` restores full-field coverage of `buildSnapshot`.
- Task 1: the migration is `000074`, not `000071`. `dev` took 000071 to 000073 for browser sessions (PR #409) before this branch merged it, so the files were renumbered at that merge (2026-12-15). Task 1's text below names the number that was free when the plan was written.
- 2026-12-22, "Before the PR" steps 2, 3 and 5: the orchestrating session arranges the independent review, the full suite and the merge, so the Codex rounds and the messages to the 2026-12-14 sessions were not done.
- 2026-12-22, Task 5: `FanOutAlertEvent` reads the org's suspension with `GetOrgSuspendedForShare` before the claim, and `ClaimAlertEventPayload` no longer reads `organizations` (`5a702234`). Decision 1 in the design's "Decisions made after approval".
- 2026-12-22, Task 5: a delayed fan-out of an earlier fire claims the event's latest payload. Documented and pinned by `TestFanOutAlertEvent_DelayedFanoutAfterReopen`, with no mechanism added (`5a702234`). Decision 2 in the same section.
- 2026-12-22, Task 7: `moveAlertEvents` runs each attempt from a savepoint, which fixes a deadlock between two renames that `dev` already had (`5d4f21ea`). Decision 3 in the same section.

### Discoveries
- Test helpers are duplicated across external test packages because PR 3 may not change `internal/testutil`: fire-time aging (`agedFireTime`/`ageAlertEvents` in `internal/alert` and `internal/notify`, `orphanAgedFireTime`/`agePastRecoveryBound` in `internal/store`), `applyEPSSScore` (alert, notify), delivery-batch assertions (alert, store), and the interleaving helpers in `internal/notify/interleave_test.go` (copies of `internal/store` test helpers). Candidates to move into `internal/testutil` after PR 3.
- `migrations/000058_resolution_delivery_kind.up.sql` still says `OrphanedAlertEvents` treats an alert delivery as proof the alert was sent. It is an applied migration and is not edited.

## Rules for every task

These apply to every task. Each task's text adds only what is specific to it.

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (this project's testing pitfalls) and the
   implementation-pitfalls entries the task names (dev/implementation-pitfalls.md).
Follow TDD: write failing test → implement → verify green. Cover the
error paths and edge cases as you write the tests — that is part of
writing them, not a separate audit afterwards.
```

```
BEFORE marking this task complete:
1. Review tests against dev/testing-pitfalls.md
2. Run tests and confirm green
If any test assertion races, flakes, or fails nondeterministically, the
fix is deterministic synchronization (here: a lock held by the test and
TestDB.WaitForLockWait, or a channel a test double blocks on) — NOT
assertion removal or weakening. If synchronization cannot make the
assertion pass reliably, STOP and raise to the dispatching agent. Do not
ship a weaker test. Weakened assertions rationalized as "CI stability
fixes" are the exact pattern this rule prevents.

Prefer mechanism assertions over symptom assertions where feasible: a
timing bound proves absence of a specific symptom; an observation-of-state
assertion (the exact payload entries in each channel's batch) proves
presence of the mechanism. When racing forces a choice between them, fix
the synchronization rather than dropping the mechanism assertion.
```

- **Red first.** Every new test is run and seen failing for the stated reason before the change that makes it pass. If a test passes before the change, it is not testing the change: stop and report. Tests marked *characterization* describe behaviour that must not change; they pass before and after.
- **Interleavings are forced, never timed.** Use a lock the test holds plus `TestDB.WaitForLockWait(t, ctx, <substring of the waiting statement>, finished)` (`internal/testutil/lockwait.go:31`). It matches any `wait_event_type = 'Lock'` wait, advisory locks included. For a sqlc query, pass its name (`"LockAlertEventFeed"`), which appears in the statement through the `-- name:` comment. For raw SQL, pass a distinctive substring. Poll `pg_stat_activity` only through `tdb.DB()` (the superuser pool, as `WaitForLockWait` does). The application role sees no other session's waits or query text. A test that holds gates, runs writers and polls at once uses `tdb.AppStore` for the writers under test and `tdb.DB()` for the gates and the polling, so that neither pool runs out of connections (each pool defaults to `max(4, NumCPU)` connections). Other tools: `startHeldCall` (`internal/store/alert_rule_test.go:305`), `waitForFeedLockWaiters` (`internal/store/alert_event_feed_test.go:104`), statement-level triggers gated on an advisory lock (`TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot`, `internal/store/retention_test.go:304`), and test doubles that block on a channel. Never use `time.Sleep` or goroutine start order.
- **Mutation check.** Run each new test that forces an interleaving, and each characterization test this plan pairs with a mutation, once against a deliberately broken implementation; it must fail. Examples: the claim without `FOR UPDATE`, or the retirement without the current-hash condition. Steps:
  1. Copy the file you will break to a path outside the repository.
  2. Break it. For a `.sql` file, run `sqlc generate`.
  3. Run the test and see it fail.
  4. Copy the saved file back. For a `.sql` file, run `sqlc generate` again.
  5. Confirm with `git diff` that the implementation is as before, and run the test green.

  Never restore with `git checkout -- <file>`: before the commit, that discards the implementation. Record each check in the commit message body.
- **CVE data** goes through the merge pipeline: `ingestPatch` (`internal/store/check_test.go:32`), `ingestCVEs` (`internal/store/alert_event_activation_test.go:25`), `merge.Ingest`, `f.ingestScore` in `internal/alert`, `ingestCVE` in `internal/notify/resolution_test.go:22`, or `SeedCorpus`. Never `INSERT INTO cves` (CLAUDE.md, "Test data seeding"). New tests create alert events through the store method under test (`RecordAlertEvent`, the page writers), never with raw inserts. The one exception is Task 1's migration tests, which run before the column exists. Raw `UPDATE`s that backdate `first_fired_at`/`last_fired_at` are allowed for age-based tests (recovery's 5-minute bound, retention's cutoff), as existing tests do.
- **Recovery eligibility.** Recovery reads only events with `last_fired_at` before its bound, the database's `now()` minus five minutes. Every recovery fixture that expects an event to be sent, or relies on recovery to skip it for another reason, ages it first: backdate `first_fired_at` and `last_fired_at` together to a fixed value well before the bound. Move any delivery `created_at` the test relates to the fire by the same interval. Only a deliberately young control stays unaged. An unaged event is skipped for its age, so a test of any other exclusion would pass for the wrong reason.
- **Comparing times.** Never compare clock readings from different transactions, or Go's `time.Now()` with the database's (`dev/testing-pitfalls.md` §16, database clock readings). Set the timestamps a test relates to fixed values, or compare readings taken in one transaction.
- **Fixtures for delivery tests.** A rule must be `active` (`SetAlertRuleStatus`) and its channel bound (`BindChannelToRule`). Otherwise the claim retires the payload (design, "Fan-out claims the payload", step 2). Existing helpers create draft rules and unbound channels: `setupDeliveryFixture` (`internal/store/notification_delivery_test.go:30`) and `mustCreateAlertRule`/`mustCreateNotificationChannel` (`internal/notify/testhelpers_test.go:17,32`). Tasks 5, 8 and 9 add an active-and-bound variant next to each helper. They do not change the existing helpers, whose other callers rely on draft rules.
- **Assertions on deliveries** check the exact payload entries of each channel's batch (`queuedCVEs` in `internal/alert/org_suspension_test.go:63` reads them), not only row counts. Each exclusion test has an eligible control in the same database.
- **sqlc.** After changing a `.sql` file, run `sqlc generate`. Then keep only the generated files with real changes: list them with `git diff --ignore-cr-at-eol --stat` and `git restore` the rest (CLAUDE.md, "Code Generators in a CRLF Checkout"). gopls may show stale "undefined" errors after generation. `go build ./...` and `go vet ./...` are the authority.
- **Raw SQL fallback.** Codex ran `sqlc generate` v1.30 on this plan's statements in plan review, and they generate as given. If one an implementer writes still fails to parse, move that statement to a Go `const` in the store file and run it in `withBypassRawTx`, using `generated.New(tx)` for the sqlc calls in the same transaction (the pattern of `upsertDeliverySQL` in `internal/store/notification_delivery.go:33` and `lockAlertEventFeedsFor` in `internal/merge/pipeline.go:635`). Record the move under Deviations.
- **Lint and vet.** Before each commit, run `go vet ./...` and `golangci-lint run --allow-parallel-runners`.
- **Commits.** One or more commits per task, each building and passing the task's tests. Use a pathspec, never `git add -A`. A commit subject that touches test assertions says what happened to them ("add", "strengthen", "preserve", "rewrite … keeping …"). After each implementation commit, add an entry in `dev/implementation-log/` (named per `dev/implementation-log/README.md`) and commit it (CLAUDE.md, "Development Workflow"). Then update this plan's banner and table in a separate commit (Living Document Contract).
- **Test runs.** Run the packages named under the task's Verification. A full `go test ./...` runs only once, before the PR, and the controller runs it, not an implementer. The test-suite audit session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` must hear about every run larger than a few targeted tests (coordinator's instruction, 2026-12-14):
  - Before dispatching each task, the controller messages that session with the packages the task's Verification runs. It does the same before any run of its own, the full run included.
  - Implementers do not send these messages. An implementer that needs a package run beyond its task's Verification asks the controller first.
  - No such run starts while one of that session's announced DB-backed runs is going. Nobody runs `docker desktop restart` without first messaging that session and the coordinator `local_8ebba107-944d-4e12-920a-8206da546f6b`. If Docker returns 500s, stop and report to the controller.
- **Scope.** PR 3 does not change `internal/testutil`. If a task appears to need a change there, stop and report: the test-suite audit session is changing those files tonight.
- **No backward compatibility.** The project has no users (CLAUDE.md). Change signatures and callers outright, with no shims or deprecated paths.

## Phase 1 — Migration

**Execution Status:** ✅ SHIPPED 2026-12-14 — `8c55d7e2`

### Task 1: `fanout_payload` column, constraint and partial index

Design: "Schema (one migration)". The schema review on 2026-12-14 passed with no failures. It noted two warnings: claim updates cannot be HOT updates, because they change a column in the partial index's predicate (low volume, accepted); and re-running the migration rebuilds even a valid index (accepted).

Files:
- Create: `migrations/000071_alert_events_fanout_payload.up.sql`, `migrations/000071_alert_events_fanout_payload.down.sql`, `migrations/alert_events_fanout_payload_test.go`.
- Modify: `internal/store/generated/models.go`. `sqlc generate` adds `FanoutPayload` to `AlertEvent`; keep only real changes.

Before writing SQL, invoke the `migration` skill (project skill). **No semicolon may appear in any comment, ABOUTME lines included.** golang-migrate splits the file on every `;`, and every DB test then fails at setup (CLAUDE.md, "Semicolons in CVErt-Ops Migration Comments"). Before committing, confirm `000071` is still the next free number on `dev` (`ls migrations/*.up.sql`).

Up file. The first line is `-- migrate:no-transaction`. Then comments without semicolons, in the style of `000062_alert_events_feed_seq.up.sql`: the column's meaning and the state table from the design. The statements, in order:
```sql
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS fanout_payload jsonb
ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_fanout_payload_not_suppressed
ALTER TABLE alert_events ADD CONSTRAINT alert_events_fanout_payload_not_suppressed
    CHECK (fanout_payload IS NULL OR NOT suppress_delivery) NOT VALID
ALTER TABLE alert_events VALIDATE CONSTRAINT alert_events_fanout_payload_not_suppressed
DROP INDEX CONCURRENTLY IF EXISTS alert_events_fanout_pending_idx
CREATE INDEX CONCURRENTLY IF NOT EXISTS alert_events_fanout_pending_idx
    ON alert_events (last_fired_at, id) WHERE fanout_payload IS NOT NULL AND last_match_state
```
Each statement ends with `;` in the file. Add a `COMMENT ON COLUMN alert_events.fanout_payload` (one sentence, no semicolon in its text).

Down file: `-- migrate:no-transaction`, then `DROP INDEX CONCURRENTLY IF EXISTS alert_events_fanout_pending_idx`, `ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS alert_events_fanout_payload_not_suppressed`, `ALTER TABLE alert_events DROP COLUMN IF EXISTS fanout_payload`.

Tests in `migrations/alert_events_fanout_payload_test.go` (package `migrations_test`). Run the files with `runMigrationFile` (`migrations/alert_events_feed_seq_test.go:28`). Read the index with `pg_get_indexdef` and `indisvalid`, as `readMatchInputsIndex` does (`migrations/match_inputs_recheck_test.go:49`). Red first: each test fails before the files exist.
Fixture rows: after a down file runs, insert events with raw SQL, with `feed_seq = nextval('alert_event_feed_seq')`. `feed_seq` is `NOT NULL` with no default (`000062`), and only `000071`'s down file has run. Do not use the store's writers: from Task 3 on, their SQL names `fanout_payload`, which the down file removed. Give each inserted event its own key `(org_id, rule_id, cve_id, material_hash)`.
- `TestAlertEventsFanoutPayloadMigration`: run the down file on the migrated test DB. Create an org and an active rule, then insert two events, one with `suppress_delivery = true`. Run the up file. Both rows have a null `fanout_payload`. The index is valid and its definition has the key columns `(last_fired_at, id)` and the predicate. An `UPDATE` setting a payload on the suppressed row fails with SQLSTATE 23514 and the constraint's name. The same `UPDATE` on the unsuppressed row succeeds.
- `TestAlertEventsFanoutPayloadMigration_DownUpAndRerun`: down, up, up again (a retried deploy), down, up. Each run succeeds; afterwards the column, the constraint (`convalidated = true` in `pg_constraint`) and a valid index exist.
- `TestAlertEventsFanoutPayloadMigration_ReplacesInvalidIndex`: a partly applied migration. Run the down file, then the up file's first statement (the column). Leave an invalid index under the index's name, the way a failed concurrent build leaves one: insert two events with the same org, then run `CREATE UNIQUE INDEX CONCURRENTLY alert_events_fanout_pending_idx ON alert_events (org_id)`. It fails on the duplicate, and `indisvalid = false` is asserted. Run the whole up file. The index is valid, not unique, and has the definition above.

Verification: `go test ./migrations -count=1`. The column must not break the rest of the store, so also run `go test ./internal/store -count=1`.

Commit: `feat(migrations): add alert_events.fanout_payload with its pending index`.

## Phase 2 — Snapshot type in the store

**Execution Status:** ✅ SHIPPED 2026-12-14 — `e5845f56`

### Task 2: `store.CVESnapshot` and one constructor for the evaluator and the dispatcher

Design: "Building the payload at fire time" (the JSON type moves to `internal/store`, so the evaluator and the dispatcher build the same JSON). Pure refactor: the delivery JSON is unchanged byte for byte.

Files:
- Create: `internal/store/cve_snapshot.go` and `internal/store/cve_snapshot_test.go`.
- Modify: `internal/notify/dispatcher.go`.

Change:
- Move the struct `cveSnapshot` (`internal/notify/dispatcher.go:18-28`) to `internal/store/cve_snapshot.go` as `CVESnapshot`, with the same fields and JSON tags in the same order.
- Add `func NewCVESnapshot(cveID string, severity sql.NullString, cvssV3, cvssV4, epss sql.NullFloat64, description string, exploitAvailable, inCISAKEV bool) CVESnapshot`. It sets the pointer fields only when `Valid`, as `buildSnapshot` does today (`dispatcher.go:139-158`).
- In `internal/notify/dispatcher.go`, replace the struct with the alias `type cveSnapshot = store.CVESnapshot`. Keep its doc comment. The alias leaves every other use in `internal/notify` unchanged: `digest.go`, `slack.go`, `template.go`, `worker.go` and their tests.
- `buildSnapshot` calls `store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score, row.EpssScore, row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev)`.
- `resolutionSnapshot` stays in `internal/notify`, embedding the alias.

Do NOT rename uses in `internal/notify`, change JSON tags, or touch `digest.go`.

Tests, in `internal/store/cve_snapshot_test.go`, red first (the type does not exist yet):
- `TestCVESnapshot_JSON`: a table of `NewCVESnapshot` inputs and the exact JSON from `json.Marshal`:
  - all fields set;
  - null severity and null scores (keys absent);
  - zero scores, `Valid` with 0.0 (keys present as `0`);
  - empty description (key absent);
  - both booleans false (keys present as `false`).

  Write the expected strings by hand from the current struct's tags. That pins today's output.
- *Characterization:* `internal/notify` tests pass unchanged, `TestFanout_BuildSnapshot_FullCVEData` (`internal/notify/dispatcher_test.go:209`) among them.

Verification: `go test ./internal/store -run TestCVESnapshot -count=1`, `go test ./internal/notify -count=1`.

Commit: `refactor(store): move the alert delivery snapshot type to the store`.

## Phase 3 — Writers store the payload

**Execution Status:** ✅ SHIPPED 2026-12-14 — `89990c1f`, `705820cd`, `a30f7711`

### Task 3: `RecordAlertEvent` stores the fire's payload, and the evaluator builds it from the candidate query

Design: "Writers" (the writer table's first column: what each statement stores on the written event), "Resolution leaves the payload", "Building the payload at fire time". Supersession (the table's second column) is Task 4. Do not add it here.

Files:
- `internal/store/queries/alert_rules.sql` (`RecordAlertEvent`), regenerated `internal/store/generated/alert_rules.sql.go`.
- `internal/store/alert_rule.go`: the `RecordAlertEvent` method and its line in `AlertRuleStore` (`:128`).
- `internal/alert/evaluator.go`: the evaluation candidate projection, `evaluateRule`, `recordMatches`, `alertEventMatches`.
- Every `RecordAlertEvent` caller and override. Find them with `grep -rn "RecordAlertEvent(" --include=*.go`; none may keep the old signature. They include the test doubles `pageCountingStore` (`internal/alert/activation_page_test.go:41`), `eventRecordFailingStore` (`internal/alert/evaluator_test.go:2245`) and `fallbackStore` (`internal/alert/org_suspension_test.go:457`). Each passes the payload through to the embedded store. Direct callers in `internal/store`, `internal/api`, `internal/alert` and `migrations/alert_events_feed_seq_test.go` pass `nil` where the payload does not matter to the test.
- Tests: `internal/store/alert_rule_test.go` and a new `internal/alert/fanout_payload_test.go`.

Store change:
- The query gains a sixth parameter, `sqlc.narg(fanout_payload)::jsonb`, inserted into `fanout_payload`. The conflict update adds `fanout_payload = EXCLUDED.fanout_payload`, so a reopen replaces any earlier payload, including a leftover one on a resolved event.
- The method becomes `RecordAlertEvent(ctx, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage) (id uuid.UUID, suppressed bool, err error)`. The generated parameter for a nullable `jsonb` is `pqtype.NullRawMessage` (as for `audit_log.old_state` in `internal/store/generated/models.go`). The method passes `pqtype.NullRawMessage{RawMessage: payload, Valid: true}` when the share-lock read found the org not suspended and `payload` is not nil. Otherwise it passes the zero value (null). The CHECK from Task 1 refuses a payload on a suppressed fire.
- Its doc comment gains: a fire with delivery enabled stores `payload` for its fan-out (Task 5 claims it); a suppressed fire stores null.
- The page query (`RecordActivationAlertEvents`, which both page writers run) adds `fanout_payload = NULL` to its conflict update. A page fire is suppressed and so stores no payload, and on a reopen it replaces any leftover payload of the resolved event. Without this, the reopen violates the CHECK: codex reproduced the SQLSTATE 23514 error on PostgreSQL 18.4. New page rows get null from the column's default.
- `ResolveAlertEvent` does not touch `fanout_payload`.

Evaluator change (design: the evaluation path gets its own projection and scanner, while dry-run and look-back keep theirs):
- Add `evaluationColumns = slices.Concat(candidateColumns, []string{"cves.severity", "cves.cvss_v3_score", "cves.cvss_v4_score", "cves.epss_score", "cves.exploit_available", "cves.in_cisa_kev"})`. These are the columns `GetCVESnapshot` reads (`internal/store/queries/cves.sql:321-325`), other than `cve_id` and `description_primary`, which `candidateColumns` already has.
- Add a row type `matchedCVE struct { cveSummary; Payload json.RawMessage }`. Embedding keeps `PostFilterField`, so `dsl.ApplyPostFilters` accepts it.
- Add `queryEvaluationCandidates`, built like `queryCandidates` (`evaluator.go:761`) but with `candidateSelect(compiled, candidateIDs, evaluationColumns)`. Its scanner reads the identity columns, then the snapshot columns into `sql.NullString`/`sql.NullFloat64`/`bool`, builds `store.NewCVESnapshot(...)` with the scanned description, and marshals it into `Payload`.
- `evaluateRule` (`:568`) calls it instead of `queryCandidates`. `queryCandidates`, `candidateColumns`, `candidateQuery`, the dry-run (`:492`), look-back (`internal/alert/lookback.go:109`) and `kept_ingest_measure_test.go` are unchanged.
- `recordMatches` passes `m.Payload` to `RecordAlertEvent`. `alertEventMatches` takes `[]matchedCVE`. The `cveExists` check before each insert stays.
- Fan-out is unchanged in this task: the evaluator still calls `Fanout(ctx, orgID, ruleID, cveID)` (Task 8 changes it).

Tests, red first unless marked:
- Store (`internal/store/alert_rule_test.go`):
  - `TestRecordAlertEvent_StoresPayload`: an insert stores the payload passed in. A reopen of a resolved event replaces it with the reopening fire's payload. Use two distinguishable payloads, for example different `epss_score`, and compare JSON semantically with `assert.JSONEq`.
  - `TestRecordAlertEvent_SuspendedStoresNoPayload`: with the org suspended, the call returns `suppressed = true` and the row's payload is null, although a payload was passed. Unsuspend, resolve, record again: the reopen stores the payload.
  - `TestRecordAlertEvent_ReopenReplacesLeftoverPayload`: record with payload P1, resolve (P1 stays, by the next test), then reopen with P2. The row holds P2.
  - `TestResolveAlertEvent_LeavesPayload`: record with a payload, resolve. The payload is unchanged and `ResolveAlertEvent`'s result is unchanged (true for an unsuppressed event of an active org).
  - `TestRecordActivationAlertEvents_StoresNoPayload` and the same for `RecordSuspendedOrgAlertEvents`: the page rows have null payloads. *Characterization* for new keys.
  - `TestPageWriters_ReopenClearsLeftoverPayload`. Its red run needs `RecordAlertEvent` to store payloads already, so sequence the TDD steps: make the `RecordAlertEvent` tests above green first, then run this test and see it fail on the CHECK (SQLSTATE 23514), then add the page conflict assignment. An event recorded through `RecordAlertEvent` with a payload is resolved, leaving the payload over. It is then reopened through `RecordActivationAlertEvents`, and in a second subtest through `RecordSuspendedOrgAlertEvents` with the org suspended. The call succeeds and counts 1. The event keeps its ID, `times_fired` went up by one, `suppress_delivery` is true and the payload is null.
- Evaluator (`internal/alert/fanout_payload_test.go`):
  - `TestEvaluate_EventStoresCandidateSnapshot`: the stored payload is the version the candidate query read, not a later read.
    - An active rule matches a CVE ingested with known severity, scores, KEV flag and description.
    - Wrap the evaluator's store in a test double that overrides `GetUnresolvedAlertEventCVEs`, as `renamingStore` does (`internal/alert/late_binding_test.go:208-219`). `evaluateRule` calls it after the candidate transaction and before recording (`evaluator.go:566-584`).
    - In the override, change the CVE through `merge.Ingest` (a new CVSS score, the CVE still matching) before delegating.
    - After `EvaluateBatch`, the event's `fanout_payload` equals, with `JSONEq`, the JSON `store.NewCVESnapshot` builds from the first ingest's values, not the second's.
  - `TestEvaluate_NilDispatcherStillStoresPayload`: the same with no dispatcher set. The payload is stored.
  - `TestEvaluate_NullAndZeroScoresMatchDispatcherJSON`: a CVE with null severity, a 0.0 CVSS v3 score and no EPSS score. The stored payload equals the JSON the dispatcher's `buildSnapshot` produces for the same CVE. Compare through `GetCVESnapshot` plus `store.NewCVESnapshot`, so the test does not reach into `internal/notify`.
  - *Characterization:* `TestEvaluate_SkipsCVERenamedAfterCandidateRead` (`internal/alert/late_binding_test.go:221`), `TestDryRunLookback_SeededCorpus` and `TestDryRunLookback_CandidateCap` pass unchanged.

Verification: `go test ./internal/store ./internal/alert ./internal/api ./migrations -count=1`.

Commits: `feat(store): record alert events with their fan-out payload`, and `feat(alert): build the fan-out payload from the candidate query` (they can be one commit if splitting them breaks the build).

## Phase 4 — Supersession

**Execution Status:** ✅ SHIPPED 2026-12-14 — `0eb7804c`, `1a2395e3`

### Task 4: a fire at the CVE's current hash retires older owed payloads

Design: "Writers", subsections "Which payloads a fire supersedes" and "Statement form". The SQL there is the specification. Implementation-pitfalls DB-28 (cleanup deletes and split upserts) explains why this stays one statement.

Files:
- `internal/store/queries/alert_rules.sql` (`RecordAlertEvent` and `RecordActivationAlertEvents`), regenerated code.
- `internal/store/alert_rule.go` (`writeSuppressedPage` reads a count from `:one`).
- `internal/store/alert_rule_test.go` and `internal/store/alert_event_activation_test.go`.

Change:
- Each upsert becomes one statement: `WITH fired AS (<the upsert> RETURNING id, org_id, rule_id, cve_id, material_hash), retired AS (<the design's UPDATE>) SELECT …`.
- `RecordAlertEvent` keeps returning `id` (`SELECT id FROM fired`). No row still maps to `uuid.Nil`.
- `RecordActivationAlertEvents` changes from `:execrows` to `:one` returning `SELECT count(*) FROM fired`. `writeSuppressedPage` returns that count, so the page writers' results are unchanged.
- The `retired` CTE is the design's text exactly:
  - it joins `cves c ON c.cve_id = ae.cve_id`;
  - it requires `ae.fanout_payload IS NOT NULL` and `ae.material_hash <> COALESCE(c.material_hash, '')`;
  - it requires that some fired row has the same org, rule and CVE and `f.material_hash = COALESCE(c.material_hash, '')`;
  - and `NOT EXISTS (SELECT 1 FROM fired f WHERE f.id = ae.id)`.
- Update both queries' comments: retirement is driven only by rows `fired` returns; inserted rows are not visible to `retired`; a reopened row is excluded by ID; `retired` locks only owed rows of the same org under the feed lock.

Do NOT add a `last_fired_at` comparison. Do NOT retire at the current hash. Do NOT change `ResolveAlertEvent`.

Tests, in `internal/store/alert_rule_test.go`.

**How the fixtures are built.** A CVE gets versions through `ingestPatch` with different CVSS v3 scores. The description is not a material field (`internal/merge/hash.go:26-39`), so changing it leaves `material_hash` as it is; codex showed that through `merge.Ingest`. After each ingest the test reads the hash back from `cves` and asserts it differs from every earlier version's. Re-ingesting an earlier version's score brings the CVE back to that version's hash; assert equality with the saved hash.

> **Verify first** (plan-review round 4 repair, not re-reviewed): before writing the scenarios, ingest three CVSS v3 versions and confirm that each gives a distinct `material_hash` and that restoring a score restores its hash. If one does not, stop and report. "Record X" means `RecordAlertEvent` at hash X with a distinguishable payload P_X, while the org is active, unless the step says otherwise.

From this task on, a current-hash fire retires older owed payloads, so fixture steps must run in the order given. Recording a step out of order retires the payload the test needs (codex showed this on PostgreSQL 18.4).

Each scenario asserts its precondition right before the operation under test. Scenarios that expect a retirement are red first. Scenarios that expect a payload to survive already pass before the change, because nothing retires yet; they are *characterization* tests, each with the mutation that must make it fail. Run each suppression variant as its own subtest on a fresh fixture, since a second fire at the same key is an open-event no-op.

1. `TestRecordAlertEvent_CurrentHashFireRetiresOlderPayload`, red first.
   - Versions: A, then B.
   - Setup:
     - with the CVE at A, record A for rule R1;
     - record A for a second rule R2;
     - for a second CVE X under R1, record X at its current hash;
     - ingest B.
   - Precondition: P_A owed for R1 and R2, P_X owed.
   - Operation: record B for R1. In the suppressed subtest, suspend the org first.
   - Expected:
     - R1's A payload is null;
     - B's payload is P_B when unsuppressed and null when suppressed;
     - R2's A payload and P_X are unchanged.
2. `TestRecordAlertEvent_ReturnsFiredIDWithOlderEvents`, *characterization*, with subtests for zero, one and three older events.
   - Setup: for each older event, ingest a version and record it. Each recording retires the one before; that is expected. Then ingest the final version N.
   - Operation: record N.
   - Expected:
     - the returned ID is N's event, read back by `(rule, cve, hash N)`, and differs from every older event's ID;
     - recording N again returns `uuid.Nil` and leaves N's payload as it was.
   - Mutation: add `RETURNING ae.id` to `retired` and make the top-level select `SELECT id FROM retired`. This generates with the same signature, and returns no ID for an insert that retires nothing, so the zero-older subtest fails.
3. `TestRecordAlertEvent_StaleFireRetiresNothing`, *characterization*, unsuppressed and suppressed subtests.
   - Versions: A (read its hash, record nothing), then B.
   - Setup: record B.
   - Precondition: the CVE is at B and P_B is owed.
   - Operation: a delayed evaluator records at hash A, passed explicitly. In the suppressed subtest, suspend the org first.
   - Expected: A's event is inserted, and P_B is unchanged.
   - Mutation: in `retired`, replace `ae.material_hash <> COALESCE(c.material_hash, '')` and `f.material_hash = COALESCE(c.material_hash, '')` with the one condition `ae.material_hash <> f.material_hash` inside the `EXISTS`. That clears P_B. Codex verified the mutation generates and fails the test.
4. `TestRecordAlertEvent_StaleFireWithThirdVersionCurrent`, *characterization*, unsuppressed and suppressed subtests. This is the design's three-version case.
   - Versions: A (read its hash), then C.
   - Setup:
     - record C, so C's event is open;
     - ingest B and record B, which retires P_C and leaves C's event open with a null payload;
     - re-ingest C's fields, so the CVE is back at C;
     - record C again, which returns `uuid.Nil`.
   - Precondition: the CVE is at C, C's event is open, and P_B is owed.
   - Operation: a delayed fire at hash A. In the suppressed subtest, suspend the org first.
   - Expected: P_B is unchanged.
   - Mutation: drop `AND f.material_hash = COALESCE(c.material_hash, '')`. That clears P_B.
5. `TestRecordAlertEvent_OpenEventFireRetiresNothing`, *characterization*.
   - Versions: B, A, then B again.
   - Setup:
     - record B;
     - ingest A and record A, which retires P_B and leaves B's event open;
     - re-ingest B's fields.
   - Precondition: the CVE is at B, B's event is open, and P_A is owed.
   - Operation: record B.
   - Expected: it returns `uuid.Nil`, and P_A is unchanged.
   - Mutation: in `retired`, replace the `EXISTS (SELECT 1 FROM fired …)` condition with `ae.org_id = $1 AND ae.rule_id = $2 AND ae.cve_id = $3` (the statement's own parameters). That retires P_A although nothing fired.
6. `TestRecordSuspendedOrgAlertEvents_Supersession`, the page writer, with the org suspended before each page call:
   - (a) *Characterization*: an already-open repeated pair and a missing CVE.
     - Setup:
       - the B, A, B setup of scenario 5 for CVE X;
       - for a CVE ID M that is not in `cves`, record an event at hash M1 with payload P_M through `RecordAlertEvent`. That method does not need a `cves` row.
     - Precondition: X is at B, B's event is open, and P_A and P_M are owed.
     - Operation: a page of `(X, B)` twice, plus `(M, M2)` at a different hash.
     - Expected: count 0, P_A and P_M unchanged, and no event exists for `(M, M2)`.
     - Mutations, each run on its own:
       - In the page query's `retired`, replace the fired-row `EXISTS` with `ae.org_id = sqlc.arg(org_id) AND ae.rule_id = sqlc.arg(rule_id) AND ae.cve_id = ANY(sqlc.arg(cve_ids)::text[])`. Codex verified it generates with the `int64` result, still counts 0, and clears P_A. The P_A assertion must fail.
       - Make the same replacement, and also replace the join on `cves c` with the scalar comparison `ae.material_hash <> COALESCE((SELECT material_hash FROM cves WHERE cve_id = ae.cve_id), '')`. A page CVE missing from `cves` then has its owed payloads retired. The P_M assertion must fail.
     - **Verify first** (round 4 repair, not re-reviewed): confirm that `RecordAlertEvent` records M's event with no `cves` row, and that the second mutation generates and fails only the P_M assertion.
     - **Deviation (2026-12-14, coordinator's decision):** the first part held. The second did not: the second mutation fails both the P_A and the P_M assertion (`internal/store/alert_event_activation_test.go:324-325`), because it keeps the first mutation's replacement, which retires P_A by itself. "Only" is dropped. The pair still shows what the check is for: P_M passes under the first mutation and fails under the second, so the P_M assertion alone detects retirement of a payload whose CVE has no `cves` row. No further mutation or fixture variant was added.
   - (b) Red first: an unseen pair repeated at the current hash.
     - Setup: versions A, then B for CVE Y; record A while active, then ingest B.
     - Precondition: P_A is owed, and Y is at B with no event.
     - Operation: a page of `(Y, B)` twice.
     - Expected: count 1, P_A null, and B's event suppressed with a null payload.
   - (c) Red first: two hashes of one CVE plus a third, owed.
     - Setup: versions T, O, then C for CVE Z; record T while active; ingest O; ingest C.
     - Precondition: P_T is owed, and Z is at C.
     - Operation: a page of `(Z, C)` and `(Z, O)`.
     - Expected: no error, count 2, and P_T null.
7. `TestRecordAlertEvent_EqualFireTimesStillRetire`, red first: the design's case (b) under "Supersession without time order".
   - Versions: A, then B.
   - Setup:
     - a test-only `BEFORE INSERT OR UPDATE … FOR EACH ROW` trigger on `alert_events` sets `NEW.last_fired_at` (and `first_fired_at` on insert) to one fixed timestamp;
     - record A.
   - Precondition: P_A is owed.
   - Operation: ingest B and record B.
   - Expected: the two rows' `last_fired_at` are equal, and P_A is null.
   - Drop the trigger at the end.
- *Characterization:* every existing `RecordAlertEvent`, activation and suspension test in `internal/store` passes, `TestRecordActivationAlertEvents_*` counts included.

Verification: `go test ./internal/store ./internal/alert -count=1`.

Commit: `feat(store): a fire at the current hash retires superseded fan-out payloads`.

## Phase 5 — `FanOutAlertEvent`

**Execution Status:** ✅ SHIPPED 2026-12-14 — `588f8d99`, `be89360c`

### Task 5: claim a payload and write every channel's delivery in one transaction

Design: "Fan-out claims the payload" (steps 1–4, the recipients paragraph, the failure paragraph and the locks paragraph). This task adds the store method only. Its callers arrive in Task 8.

Files:
- `internal/store/queries/alert_rule_channels.sql` (new query `ListFanoutRecipients`) and `internal/store/queries/alert_rules.sql` (new query `ClaimAlertEventPayload`), regenerated code.
- `internal/store/notification_delivery.go` (new method `FanOutAlertEvent`).
- `internal/store/alert_event_fanout_test.go` (new).

Queries:
- `ClaimAlertEventPayload :one`, parameters `id`, `org_id`, `only_if_open boolean`. It returns the payload as it was before the claim, plus `rule_id`:
  ```sql
  WITH claimed AS (
      SELECT id, rule_id, fanout_payload FROM alert_events
      WHERE alert_events.id = sqlc.arg(id) AND alert_events.org_id = sqlc.arg(org_id)
        AND fanout_payload IS NOT NULL
        AND (NOT sqlc.arg(only_if_open)::boolean OR last_match_state)
        AND NOT EXISTS (SELECT 1 FROM organizations o
                        WHERE o.id = alert_events.org_id AND o.suspended_at IS NOT NULL)
      FOR UPDATE
  )
  UPDATE alert_events ae SET fanout_payload = NULL
  FROM claimed WHERE ae.id = claimed.id
  RETURNING claimed.rule_id, claimed.fanout_payload;
  ```
  The predicate columns are qualified with `alert_events.`, because sqlc v1.30 rejects the unqualified form ("column reference "id" is ambiguous"). With that, codex ran `sqlc generate` on this query and the Task 3/4/8 queries: the claim row's payload is `pqtype.NullRawMessage`, the page count is `int64`, and `OrphanedAlertEventsParams.RowLimit` is `int32`. `FOR UPDATE` under READ COMMITTED re-checks the `alert_events` conditions on the row's newest version after a wait. A second claim that waited on a committed first claim therefore finds a null payload and returns no row. One that waited on a first claim that rolled back finds the payload and claims it. The comment says so. Per the design, the org check reads without locks: a suspension committed after the claim does not undo it.
- `ListFanoutRecipients :many`, parameters `rule_id`, `org_id`:
  ```sql
  SELECT nc.id FROM alert_rules r
  JOIN alert_rule_channels arc ON arc.rule_id = r.id AND arc.org_id = r.org_id
  JOIN notification_channels nc ON nc.id = arc.channel_id
  WHERE r.id = sqlc.arg(rule_id) AND r.org_id = sqlc.arg(org_id)
    AND r.deleted_at IS NULL AND r.status NOT IN ('draft', 'disabled')
    AND nc.deleted_at IS NULL
  ORDER BY nc.id;
  ```
  The statuses are those the channel-delete pre-flight treats as inactive (`ChannelHasActiveBoundRules`, `internal/store/queries/notification_channels.sql:66`).

Method: `func (s *Store) FanOutAlertEvent(ctx context.Context, orgID, eventID uuid.UUID, onlyIfOpen bool, debounceSeconds int) (claimed bool, err error)`. It runs in `withBypassRawTx`, with `q := generated.New(tx)`:
1. `ClaimAlertEventPayload`. `sql.ErrNoRows` returns `false, nil`, and nothing is written.
2. `ListFanoutRecipients`.
3. For each channel, in the returned order, `tx.ExecContext(ctx, upsertDeliverySQL, orgID, ruleID, channelID, payload, debounceSeconds)`. Any error returns it, which rolls back the claim.
4. Commit and return `true, nil`. With no recipients this commits the claim with no delivery; the obligation is retired.

The doc comment states the claim conditions, the rollback behaviour, and the lock order: the event row, then batch rows in channel-ID order. It also states that event writers never take batch rows and the delivery worker never takes event rows. `UpsertDelivery`, `UpsertResolutionDelivery` and their shared `upsertOpenBatch` are unchanged. `FanoutResolution` keeps using `UpsertResolutionDelivery`, and the store tests' `mustUpsertDelivery` keeps using `UpsertDelivery`. Update the `ListActiveChannelsForFanout` comment (`internal/store/queries/alert_rule_channels.sql:22`): after Task 8, only resolution fan-out uses it.

Do NOT take the feed lock. Do NOT read suspension with `FOR SHARE`. Do NOT write one transaction per channel.

Tests in `internal/store/alert_event_fanout_test.go`, all red first (the method does not exist). Add an active-and-bound fixture helper there: it creates an org, an active rule and one or more webhook channels bound to the rule, and records an event with a payload through `RecordAlertEvent`. Assert batch contents by reading `notification_deliveries.payload` for `(rule_id, channel_id, kind = 'alert', status = 'pending')`.
- `TestFanOutAlertEvent_WritesEachChannelAndClaims`: two channels. Both get one pending alert delivery whose payload array is exactly `[P]`. The event's payload is null and the call returned `true`. A second call returns `false` and changes nothing.
- `TestFanOutAlertEvent_SuspendedOrgKeepsPayload`: the org is suspended. The call returns `false`, writes nothing and the payload stays. Unsuspend: the next call writes. The control is the unsuspended case.
- `TestFanOutAlertEvent_InactiveRuleRetires`: subtests for a draft rule, a disabled rule and a deleted rule. Each claims (`true`), writes nothing, and leaves a null payload. An `activating` rule and an `error` rule write (the controls).
- `TestFanOutAlertEvent_NoBoundChannelRetires`: no binding, and separately a bound but deleted channel. The claim commits with no delivery.
- `TestFanOutAlertEvent_UpsertFailureRollsBackEveryChannel`: two channels. A test-only `BEFORE INSERT … FOR EACH ROW` trigger on `notification_deliveries` raises for the channel with the larger ID, so the first upsert succeeds before the second fails (the claim upserts in channel-ID order). The call returns an error. Neither channel has a delivery and the payload is still on the event. Drop the trigger: the next call writes both.
- `TestFanOutAlertEvent_OnlyIfOpen`: the event is resolved. `onlyIfOpen = true` returns `false`, writes nothing and keeps the payload. `onlyIfOpen = false` writes it. This is the evaluator's own fan-out after a stale resolve (design, "Resolution leaves the payload").
- **Waiting for two waiters.** `WaitForLockWait` returns once any session waits, so it cannot show that two do. Add a local helper in `alert_event_fanout_test.go`:
  - It polls `pg_stat_activity` through `tdb.DB()`, for `count(DISTINCT pid) >= n` among sessions of the current database with `wait_event_type = 'Lock'` and a query text containing a given substring.
  - Do not poll through `AppStore`, as `waitForFeedLockWaiters` does with `pg_locks`. Codex showed the application role sees zero waiters there.
  - It has a 10-second deadline, and it fails early when any of the operations' completion channels closes.
- `TestFanOutAlertEvent_ConcurrentClaimsOneWrites`: transaction H locks the event row (`SELECT … FOR UPDATE`). Two `FanOutAlertEvent` calls start in goroutines. Wait with the helper until two distinct sessions wait in the claim statement. H commits without changes. Exactly one call returns `true`. Each channel's batch is `[P]`, not `[P, P]`.
- **Holding a claim or a writer mid-transaction.** These tests stop a transaction after its first lock with a test-only trigger that waits on an advisory lock the test holds (`pg_advisory_xact_lock(<test key>)` in the trigger body):
  - a `BEFORE INSERT … FOR EACH STATEMENT` trigger on `notification_deliveries` holds a `FanOutAlertEvent` after its claim and before its first delivery;
  - an `AFTER INSERT OR UPDATE … FOR EACH STATEMENT` trigger on `alert_events` holds a `RecordAlertEvent` after its upsert, before commit.

  Wait for the held statement with `WaitForLockWait`, then release by committing the test's lock transaction. Create each trigger in the test's own database clone, and drop it at the end.
- `TestFanOutAlertEvent_SecondClaimWritesAfterFirstRollsBack`: claim A is held after its claim (the `notification_deliveries` trigger). Claim B waits on the event row. When released, the trigger raises only on its first run. It decides with a test-only sequence (`IF nextval('<test seq>') = 1 THEN RAISE …`), because a sequence advance is not rolled back with A. Create the sequence with `GRANT USAGE ON SEQUENCE <test seq> TO cvert_ops_app`: claims running through `tdb.AppStore` otherwise fail with "permission denied for sequence" (codex probe). A flag-table delete would be, and codex showed on PostgreSQL 18.4 that B then raises too. So A rolls back, and B's insert passes. B then claims and writes `[P]`. Release the gate only after B is seen waiting. Assert that A's error contains the trigger's own exception message, that B returned `true`, and that each channel has exactly one `P`.
- `TestFanOutAlertEvent_ClaimAndReopen`: the design's "claim against reopen, both lock orders" cases, with distinguishable payloads P1 (first fire) and P2 (reopen). Each starts from an event recorded with P1 and then resolved, so P1 is left over:
  - claim first: a claim with `onlyIfOpen = false` claims P1 and is held before its deliveries (the `notification_deliveries` trigger). `RecordAlertEvent` reopens the event with P2 and waits on the event row (seen with `WaitForLockWait`). Release. The claim commits `[P1]`, then the reopen commits and the event holds P2. A later claim adds P2, giving `[P1, P2]`.
  - reopen first: `RecordAlertEvent` reopens the event with P2 and is held after its upsert (the `alert_events` trigger). A claim with `onlyIfOpen = false` waits on the row. Release. The claim writes `[P2]`, and a later claim finds nothing.
  - suppressed reopen while a claim waits: `RecordActivationAlertEvents` reopens the event while the org is active (activation pages are always suppressed, and Task 3 makes the page reopen clear the payload). It is held after its upsert (the `alert_events` trigger). A claim with `onlyIfOpen = false` waits on the row. Release. The claim finds a null payload, returns `false` and writes nothing. Do not suspend the org for this case: the claim's suspension check excludes the row before it waits, so the claim never waits (codex probe on PostgreSQL 18.4). The suspended-org case is `TestFanOutAlertEvent_SuspendedOrgKeepsPayload`.
- `TestFanOutAlertEvent_LeftoverSupersededBeforeDelayedFanout`: an event with an owed payload at A is resolved, so its payload is left over. The CVE changes to B and a fire at B is recorded (retiring A per Task 4). A delayed `FanOutAlertEvent` for A with `onlyIfOpen = false` writes nothing.
- `TestFanOutAlertEvent_TwoEventsOneRuleConcurrent`: two events, E1 with payload P1 and E2 with P2, on one rule with two channels. Open batches already exist for both channels: create them with a first claim of a third event, payload P0. Steps:
  1. A holder transaction locks the lower-ID channel's open batch row (`SELECT … FROM notification_deliveries WHERE id = $1 FOR UPDATE`).
  2. `FanOutAlertEvent` for E1 and for E2 start in goroutines.
  3. Wait with the two-waiter helper until two distinct sessions wait in the delivery upsert (substring `INSERT INTO notification_deliveries`).
  4. The holder commits.

  Both calls return `true` with no error. Each channel's batch array holds exactly P0, P1 and P2, once each.

Mutation check: remove `FOR UPDATE` from the claim and confirm `TestFanOutAlertEvent_ConcurrentClaimsOneWrites` fails.

Verification: `go test ./internal/store -run 'TestFanOutAlertEvent' -count=1`, then `go test ./internal/store -count=1`.

Commit: `feat(store): claim an alert event's fan-out payload with its deliveries`.

## Phase 6 — Retention keeps owed events

**Execution Status:** ✅ SHIPPED 2026-12-14 — `36c9c1c8`

### Task 6: `CleanupAlertEvents` keeps open events whose fan-out is owed

Design: "Retention". Implementation-pitfalls DB-28 (cleanup deletes and split upserts).

Files:
- `internal/store/queries/retention.sql` (`CleanupAlertEvents`), regenerated `internal/store/generated/retention.sql.go`.
- `internal/store/retention_test.go`.

Change: the CTE adds `AND (fanout_payload IS NULL OR NOT last_match_state)`. Add a comment sentence: an open event whose fan-out is owed is kept, and `FOR UPDATE` re-checks this on the newest version.

Tests, red first:
- `TestCleanupAlertEvents_KeepsOwedOpenEvent`: an expired open event with an owed payload is kept. An expired open event with a null payload (the control) is deleted. After the kept event's payload is claimed through `FanOutAlertEvent` on an active, bound rule, a cleanup with the same cutoff deletes it.
- `TestCleanupAlertEvents_DeletesResolvedEventWithLeftoverPayload`, *characterization*: an expired resolved event with a leftover payload is deleted. Mutation: write the condition as `fanout_payload IS NULL`. The test must fail.
- `TestCleanupAlertEvents_KeepsEventWhosePayloadBecomesOwedAfterSnapshot`: reuse the statement-trigger gate of `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot` (`retention_test.go:304`), with a cutoff later than the reopening statement's time. The reopened event is then still expired by age, and only its owed payload keeps it. Steps:
  1. Cleanup waits on the gate.
  2. Reopen the expired, resolved event through `RecordAlertEvent` with a payload, and commit.
  3. Release the gate. The event exists.
  4. Claim the payload and run a cleanup with the same cutoff. The event is deleted.
- *Characterization:* the existing `TestCleanupAlertEvents_*` tests pass.

Verification: `go test ./internal/store -run TestCleanup -count=1`, `go test ./internal/store ./internal/retention -count=1`.

Commit: `feat(store): retention keeps open alert events whose fan-out is owed`.

## Phase 7 — Merge rename

**Execution Status:** ✅ SHIPPED 2026-12-14 — `3f096434`, `5d9f25f9`

### Task 7: the rename retires or rewrites payloads

Design: the writer table's two "Merge rename" rows and the "Rename" subsection.

Files:
- `internal/merge/pipeline.go` (`moveAlertEvents`, `:564-604`).
- `internal/alert/late_binding_test.go`, which already covers the rename's alert-event move. `internal/merge` has no alert-event tests.

Change. Both statements in the loop body change; the loop, the feed locks and the `locked` array stay as they are.
- **Move statement.** Add to its `SET`:
  ```sql
  fanout_payload = CASE
      WHEN EXISTS (SELECT 1 FROM alert_events o
                   WHERE o.org_id = a.org_id AND o.rule_id = a.rule_id
                     AND o.cve_id = $2 AND o.last_match_state)
      THEN NULL
      ELSE jsonb_set(a.fanout_payload, '{cve_id}', to_jsonb($2::text))
  END
  ```
  `jsonb_set` of null is null. The `EXISTS` reads the statement's snapshot, so events moved by this same statement do not count.
- **Close statement.** It becomes:
  ```sql
  UPDATE alert_events
  SET fanout_payload = NULL,
      last_match_state = false,
      feed_seq = CASE WHEN last_match_state THEN nextval('alert_event_feed_seq') ELSE feed_seq END
  WHERE cve_id = $1 AND org_id = ANY($2) AND (last_match_state OR fanout_payload IS NOT NULL)
  ```
  Only events that change from open to resolved get a new feed position. `CASE` evaluates `nextval` only in the branch taken.
- Update the function's doc comment with the three outcomes.

Tests in `internal/alert/late_binding_test.go`.

**The rename fixture, which Task 8 reuses.** Add `newRenameFixture(t, canonical canonicalState, source sourceState) *renameFixture`, built on `newCVEListFixture` and its recording `mockDispatcher`. That dispatcher claims nothing, so every stored payload stays on its event for the assertions. Model the setup on `TestLateBinding_EventCollidingAtTargetIsClosed` (same hash) and `TestLateBinding_UnchangedTargetResolvesMovedAlert` (other hash).

The fixture's rule matches through a watchlist of CVE IDs. `f.push` (`internal/alert/watchlist_cve_test.go:64-77`) replaces the watchlist's whole contents on each call, so every step below states the full list. The promotion's `kevPatch` sets `InCISAKEV = true`, and the merge accepts a KEV assertion from any source (`internal/merge/resolve.go:194-201`). So matching and non-matching are controlled by the watchlist contents, never by the CVE's KEV flag.

The fixture builds, in order:
1. The canonical CVE and the source's native-ID advisory, ingested with `merge.Ingest` and `kevPatch` as the existing tests do. No channel is bound to the rule. For the same-hash states, both have the same material content, so they share a hash. For the other-hash states, the canonical CVE gets a different CVSS v3 score, so its hash differs. Assert that relation.
2. The canonical event, by `canonicalState`, with the watchlist holding only the canonical ID while it fires. Save each event's ID when it fires: `eventFor` selects by rule and CVE without a hash or ordering (`late_binding_test.go:27-35`), so it cannot tell two events of one CVE apart.
   - `canonicalNone`: no canonical event.
   - `canonicalOpenSameHash`: an open event at the shared hash.
   - `canonicalResolvedSameHash`:
     - start as `canonicalOpenSameHash`;
     - claim its payload with `FanOutAlertEvent(ctx, org, id, false, 0)`; no channel is bound, so the claim retires it with no delivery;
     - set the watchlist to only the native ID and evaluate the canonical ID, which resolves the canonical event.

     It keeps the hash it fired at.
   - `canonicalOpenOtherHash`: an open event at the canonical CVE's own hash.
   - `canonicalOpenOtherHashSuppressed`: the same, with the org suspended during the fire and unsuspended after it.
   - `canonicalResolvedOtherHash`: as `canonicalOpenOtherHash`, then claimed and resolved as above.
3. The source event, by `sourceState`, fired by evaluating the native ID. The watchlist holds both IDs for the open-canonical states, so the canonical event stays open. It holds only the native ID for the others.
   - `sourceOpen`: left open with its payload;
   - `sourceResolvedLeftover`: then resolved by removing the native ID from the watchlist and evaluating it. Resolution leaves the payload, so it is left over.
4. Before the promotion, assert each event's open state, `suppress_delivery`, payload and hash relation. Save the source's payload and `feed_seq` for the comparisons below.
5. The promotion: `merge.Ingest(ctx, tdb.AppStore, kevPatch(cve, native), "osv")`.

It returns the saved event IDs, the saved source payload and `feed_seq`, a `payloadOf(id)` reader, and `feedSeqOf(id)`.

> **Verify first** (plan-review round 4 repair, not re-reviewed): the watchlist sequence and the step-4 assertions are the check. Build each fixture state once and confirm its step-4 assertions pass before writing the tests on it. If a state cannot be reached as written, stop and report: do not work around it.

Task 7's tests assert stored payloads and event states only. Task 8 adds separate delivery tests on the same fixture and does not edit these.
- `TestLateBinding_SameHashCollisionRetiresPayload`, with `canonicalOpenSameHash` and `canonicalResolvedSameHash` subtests and `sourceOpen`. After the promotion, the source event is still on the native ID, closed, with a null payload. With the resolved canonical event, one more step in three subtests:
  - matching, org active: set the watchlist to the canonical ID and batch-evaluate. The evaluation reopens the canonical event, which stores its new payload. A reopen needs the match at the event's own hash: assert `cves.material_hash` equals the event's hash before evaluating. If the promotion's re-merge changed it, re-ingest the canonical content it fired with first, because an evaluation at another hash would insert a new event instead;
  - not matching: set the watchlist to no ID (or another CVE) and evaluate the canonical ID. The canonical event stays resolved, and both payloads are null;
  - matching, org suspended: as the matching case, with the org suspended. The canonical event reopens with `suppress_delivery = true` and a null payload. The source payload is null.
- `TestLateBinding_OpenEventAtOtherHashRetiresMovedPayload`, with `canonicalOpenOtherHash` and `canonicalOpenOtherHashSuppressed` subtests and `sourceOpen`. The source event moves to the canonical ID and its payload is null.
- `TestLateBinding_MovedPayloadRewritesCVEID`, with `canonicalResolvedOtherHash` and `canonicalNone` subtests and `sourceOpen`. The source event moves, and its payload is kept with `cve_id` equal to the canonical ID and every other key unchanged (`JSONEq` against the original with `cve_id` replaced).
- `TestLateBinding_ResolvedSourceLeftoverRetiredWithoutNewPosition`, with `canonicalOpenSameHash` and `sourceResolvedLeftover`. The source payload is null after the promotion, and its `feed_seq` is unchanged.

Every assertion on a payload is red first. On Task 6's code, the rename does not touch payloads. The assertions on positions and closing are characterization; say so in each test's comment.
- *Characterization:* `TestLateBinding_MovesOpenAlertToNewCVE`, `_EventCollidingAtTargetIsClosed`, `_UnchangedTargetResolvesMovedAlert` and `_RenamedCVEReachesBatch` pass; their feed-position assertions included.

Verification: `go test ./internal/alert -run 'TestLateBinding|TestRecheck_LateBinding' -count=1`, then `go test ./internal/merge ./internal/alert -count=1`.

Commit: `feat(merge): a CVE rename retires or rewrites alert fan-out payloads`.

## Phase 8 — Fan-out and recovery claim the payload

**Execution Status:** ✅ SHIPPED 2026-12-14 — production `f49521a8`, tests `a18a444f`, `4fe93de2`, `6642dc7c`, `955102a1`, review fixes `b91199ac`, `7df6558f`, `3a0be84b`

### Task 8: `Fanout` and `RecoverFanout` call `FanOutAlertEvent`, and recovery scans owed payloads

Design: "Fan-out claims the payload" (the first paragraph), "Recovery" (the query and the claim re-check), and the evaluator part of "Tests". The cursor traversal is Task 9. Here `runRecovery` makes one pass over the first page.

Files:
- `internal/notify/dispatcher.go`: `Fanout` and the new `RecoverFanout`.
- `internal/alert/evaluator.go`: the `Dispatcher` interface (`:60-63`) and the call at `:688`.
- `internal/store/queries/notification_deliveries.sql` (`OrphanedAlertEvents`), regenerated code.
- `internal/store/notification_delivery.go` (`OrphanedAlertEvents`, `:300`).
- `internal/notify/worker.go` (`runRecovery`, `:591-605`).
- Tests:
  - `internal/alert/evaluator_test.go`: `mockDispatcher` `:895-917`, `failingDispatcher` `:1676-1690`.
  - `internal/alert/resolution_notification_test.go`: `failingResolutionDispatcher` `:341-352`.
  - `internal/alert/reopen_event_test.go`, `internal/alert/match_inputs_recheck_test.go` and `internal/alert/watchlist_cve_test.go`: helpers that count fan-outs by CVE.
  - `internal/alert/org_suspension_test.go`: `TestStaleSuspensionHint_SuspendedDuringFallback` `:568`.
  - `internal/notify/dispatcher_test.go`.
  - `internal/notify/resolution_test.go`: `TestWorker_AlertWebhookBodyStaysAnArray` `:243`.
  - `internal/notify/worker_test.go`: `:1049`, `:1096`.
  - `internal/notify/recovery_test.go` (new, with ABOUTME lines): the end-to-end recovery tests below.
  - `internal/notify/export_test.go`: setters for the recovery page size, bound source and page source.
  - `internal/store/notification_delivery_test.go`: the orphan tests at `:465, 509, 544, 576, 1044, 2344, 2384`, and `insertAlertEventBackdated` `:434`.
  - `internal/alert/late_binding_test.go`: the Task 7 follow-up assertion.

Change:
- `alert.Dispatcher` becomes `Fanout(ctx context.Context, orgID, eventID uuid.UUID) error` plus the unchanged `FanoutResolution(ctx, orgID, ruleID uuid.UUID, cveID string) error`. Update its doc comment.
- `notify.Dispatcher.Fanout(ctx, orgID, eventID)` calls `d.st.FanOutAlertEvent(ctx, orgID, eventID, false, d.debounceSeconds)` and returns its error, discarding `claimed`.
- `RecoverFanout(ctx, orgID, eventID)` does the same with `true`.
- The private `fanout` helper, `upsertDeliveryFunc` and `buildSnapshot` remain for `FanoutResolution` only. Rename nothing else.
- Update the comments that become false:
  - `Fanout`'s doc comment: one transaction over every channel, and a failure returns the error and leaves the payload for recovery;
  - `FanoutResolution`'s: it builds its payload from the CVE's current row and keeps per-channel error handling, which is logged and not returned (`dispatcher.go:74` currently says its error behaviour matches `Fanout`'s);
  - the file's ABOUTME lines (`dispatcher.go:1-2`): only resolution builds a snapshot;
  - in `RecordAlertEvent`'s doc comment (`internal/store/alert_rule.go:353-355`), the sentence saying delivery recovery reads `suppress_delivery`: recovery reads the payload;
  - the `OrphanedAlertEvents` store method's doc comment (`internal/store/notification_delivery.go:296-299`), which defines orphans by the absence of delivery rows: orphans are open events with an owed payload, older than the bound, read in `(last_fired_at, id)` order from a cursor.
- The evaluator calls `e.dispatcher.Fanout(ctx, orgID, eventID)` under the same guard (`eventID != uuid.Nil && !suppressed`), still logging and continuing on error.
- `OrphanedAlertEvents :many`, parameters `cursor_time`, `cursor_id`, `bound`, `row_limit`, returns `org_id, id, last_fired_at`:
  ```sql
  SELECT ae.org_id, ae.id, ae.last_fired_at
  FROM alert_events ae
  WHERE ae.fanout_payload IS NOT NULL
    AND ae.last_match_state
    AND ae.last_fired_at < sqlc.arg(bound)::timestamptz
    AND (ae.last_fired_at, ae.id) > (sqlc.arg(cursor_time)::timestamptz, sqlc.arg(cursor_id)::uuid)
    AND NOT EXISTS (SELECT 1 FROM organizations o
                    WHERE o.id = ae.org_id AND o.suspended_at IS NOT NULL)
  ORDER BY ae.last_fired_at, ae.id
  LIMIT sqlc.arg(row_limit);
  ```
  Its comment names the partial index `alert_events_fanout_pending_idx` and says deliveries are not part of the condition. Remove the old comments about deliveries and newer fires.
- Add a store method `AlertRecoveryBound(ctx) (time.Time, error)`, which runs the sqlc query `AlertRecoveryBound` (in `notification_deliveries.sql`, `SELECT (now() - interval '5 minutes')::timestamptz`) in a bypass transaction.
- `Store.OrphanedAlertEvents(ctx, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int)` replaces the old method.
- `runRecovery`, on each pass:
  - reads the bound through `w.recoveryBound`; on error, logs it and returns;
  - lists the first page from the zero cursor (`time.Time{}`, `uuid.Nil`) with limit `w.recoveryPageSize` through `w.orphanPage`; on error, logs it and returns;
  - calls `w.dispatcher.RecoverFanout(ctx, row.OrgID, row.ID)` for each row, logging each failure with `org_id` and `event_id`.

  Task 9 replaces the single page with the traversal.
- The `Worker` fields behind those calls, set in its constructor:
  - `recoveryPageSize int`, default the constant `defaultRecoveryPageSize = 100`;
  - `recoveryBound func(context.Context) (time.Time, error)`, default `store.AlertRecoveryBound`;
  - `orphanPage`, default `store.OrphanedAlertEvents`.

  Test-only setters for all three go in `internal/notify/export_test.go`, which exists and holds `CaptureLog`/`LogCapture` (`:137-167`). Task 9's red runs need these seams in Task 8's code.

Test changes. Keep what each test protects, and never delete a test: rewrite it.
- `mockDispatcher` keeps its recorded fields `orgID`, `ruleID` and `cveID`, and adds `eventID`. It reads the event's rule and CVE **at the time of the call**, through a lookup function the fixture sets when it builds the mock (`func(ctx, eventID) (ruleID uuid.UUID, cveID string, err error)`, backed by a query on `alert_events` through the fixture's `TestDB`). A lookup made later would credit a call made under the native ID to the canonical ID after a rename. `TestLateBinding_MovesOpenAlertToNewCVE` (`late_binding_test.go:59-84`) asserts the opposite and would fail. With the fields kept, the counting helpers (`fanoutsFor` in `reopen_event_test.go:19`, `fanouts` in `match_inputs_recheck_test.go:80` and `watchlist_cve_test.go:87`) and the direct read of `disp.calls[0].cveID` in `TestEvaluateRealtime_FanoutCalledForNewEvent` (`evaluator_test.go:945-946`) keep working, with their assertions unchanged. That test also asserts the recorded `eventID` is the ID `RecordAlertEvent` stored for the rule and CVE. A mock built without a lookup fails the test on its first call, with a message naming the missing lookup.
- `failingDispatcher` and `failingResolutionDispatcher` take the new signature.
- `internal/notify/dispatcher_test.go`: each `Fanout` test creates its event through `RecordAlertEvent` with a payload, on an active rule with bound channels (add the fixture helper in `internal/notify/testhelpers_test.go`, next to the existing ones), then calls `Fanout(ctx, orgID, eventID)`:
  - `TestFanout_NoChannels_NoOp` becomes "no bound channel: the claim retires the payload, no delivery";
  - `TestFanout_SingleChannel_CreatesDeliveryRow`, `_MultiChannel` and `_Debounce_AppendsToExistingRow` assert the batch payloads hold the event's payload;
  - `_Debounce_AppendsToExistingRow` replaces its claim-based check that the window is still open (`dispatcher_test.go:158-173`), which depends on the time the test takes. It asserts `send_after - updated_at = interval '5 seconds'` on the batch row: one upsert sets both from one transaction clock (`internal/store/notification_delivery.go:46-50`). It keeps a not-claimable check by setting `send_after` to a fixed far-future value before calling `ClaimPendingDeliveries` and asserting the row is not claimed;
  - `TestFanout_BuildSnapshot_FullCVEData` becomes `TestFanout_SendsStoredPayload`: the delivery carries the event's stored payload verbatim, after the CVE row is changed through `ingestCVE`. Its raw `INSERT INTO cves` goes away. Building the snapshot from CVE columns is covered by Task 2's and Task 3's tests.
- `TestWorker_AlertWebhookBodyStaysAnArray` (`internal/notify/resolution_test.go:243`): the same fixture change. The body assertion is unchanged.
- The orphan tests in `internal/store/notification_delivery_test.go` are rewritten to the stored payload. Events are created with `RecordAlertEvent` and a payload, then backdated past the bound with a raw `UPDATE` of `first_fired_at`/`last_fired_at`. `insertAlertEventBackdated` is removed once it has no callers. Call the new query with the zero cursor and a bound of `now()`, and assert on event IDs:
  - `TestOrphanedAlertEvents`: an owed open event older than the bound is returned. After its payload is claimed with `FanOutAlertEvent`, it is not.
  - `_ReopenedEventWithoutNewDelivery`: a reopened event's new payload is returned, even with an older succeeded delivery on the rule.
  - `_ResolutionDeliveryIsNotProofOfAlert`: a resolution delivery on the rule does not hide an owed event.
  - `_FailedOrCancelledDeliveryIsNotOrphan`: an event whose delivery failed or was cancelled after its claim is not returned. Its payload is null, so the delivery's status no longer matters.
  - `_SuppressedAndNonMatchingExcluded`: a suppressed event and a resolved event with a leftover payload are not returned. The resolved one is created by recording and then resolving.
  - `_SkipsSupersededEvent`: an event whose payload a current-hash fire retired is not returned.
  - `_SkipsSuspendedOrg`: a suspended org's owed event is not returned. After unsuspend, it is.
- `TestWorker_Recovery_OrphanedEvents` (`worker_test.go:1049`): the event is created through `RecordAlertEvent` with a payload and backdated. Recovery writes one delivery carrying that payload, and the event's payload is null. `TestWorker_Recovery_NilDispatcher_NoOp` is unchanged.
- `TestStaleSuspensionHint_SuspendedDuringFallback`, rewritten for the claim as the design's evaluator test paragraph says:
  - the org is suspended after the first fire is recorded and before its fan-out, so `st.afterFirstFire` suspends it and the fan-out finds it suspended;
  - that first fire keeps its payload and has no delivery while the org is suspended;
  - the second fire is recorded suppressed, with no payload;
  - after unsuspend, age both events past the recovery bound (each one's `first_fired_at` and `last_fired_at`), so the second is excluded for being suppressed with no payload rather than for its age. Then run one recovery pass. The test is in package `alert_test`, which cannot use `notify_test`'s `newTestWorker`, and `resolutionFixture` does not keep its dispatcher. So build `notify.NewDispatcher(f.tdb.Store, 300)` and a worker with `notify.NewWorker` (a positive `MaxConcurrentPerOrg`), call `SetDispatcher`, then `RunRecoveryOnce`. `queuedCVEs` is exactly the first CVE.
- Task 7's rename tests stay as they are. Only `newRenameFixture`'s `mockDispatcher` changes, to the new signature (above).

New tests. Each is red first against Task 7's code unless marked. On that code, `Fanout` still builds its payload from the CVE's current row, and recovery still guesses from delivery times.
- `TestRecoverFanout_ResolvedAfterScanWritesNothing` (`internal/notify`): the scan returns an owed open event. The event resolves. `RecoverFanout` for that ID writes nothing. The evaluator's `Fanout` for the same leftover payload writes it. Mutation: make `RecoverFanout` pass `false`. The test must fail.
- Rename deliveries (`internal/alert/late_binding_test.go`), new test functions on Task 7's `newRenameFixture`.
  - The fixture runs to the end of its promotion with the recording dispatcher. Then bind a webhook channel to the rule and call `SetDispatcher(notify.NewDispatcher(tdb.Store, 0))` on the fixture's evaluator. Assert the rule has no delivery yet, then run the step under test.
  - `TestLateBinding_RenameDeliveries_SameHashResolvedCanonical` (`canonicalResolvedSameHash`, `sourceOpen`), three subtests on the same three steps as Task 7's:
    - matching, org active, red first: one delivery, whose batch array is exactly the canonical event's new payload. Read the payload just before the dispatcher claims it, through a blocking dispatcher double that delegates. The canonical payload is null afterwards. That null is what fails on Task 7's code, whose `Fanout` does not claim the payload;
    - not matching, *characterization*: no delivery;
    - matching, org suspended, *characterization*: no delivery. After unsuspend, age both events past the recovery bound and run a recovery pass: still no delivery.
  - `TestLateBinding_RenameDeliveries_ResolvedSourceLeftover` (`canonicalOpenSameHash`, `sourceResolvedLeftover`), red first: `Fanout(ctx, org, sourceID)` writes nothing. Task 7's `Fanout` builds and sends the CVE's current row.
  - **Verify first** (round 4 repair, not re-reviewed): run each subtest on Task 7's code before the change, and confirm its red or characterization label holds.
- `TestFanout_UpsertFailureReturnsErrorAndKeepsPayload` (`internal/notify`): a test-only trigger makes the delivery insert fail. `Fanout` returns a non-nil error, and the event's payload is unchanged.
- `TestAlertRecoveryBound` (`internal/store`). Write the bound as an sqlc query, `AlertRecoveryBound :one` (`SELECT (now() - interval '5 minutes')::timestamptz`), which the store method runs in a bypass transaction.
  - The test opens one transaction on `tdb.DB()` and runs `generated.New(tx).AlertRecoveryBound` and `SELECT now()` in it. `now()` is the same within a transaction, so the bound equals exactly `now()` minus five minutes.
  - A second subtest calls the public `Store.AlertRecoveryBound` and checks only that it succeeds and returns a non-zero time.
  - Compare no clock readings across transactions.
- `TestEvaluate_FanoutSendsStoredSnapshot` (`internal/alert/fanout_payload_test.go`):
  - The evaluator's dispatcher is a double that blocks before delegating to the real dispatcher.
  - While it blocks, read the event's stored payload, then change the CVE through `merge.Ingest` (a new CVSS score).
  - Release the double.
  - The delivery's payload array holds exactly the stored payload (the fire-time score, not the new one), and the event's payload is null.
- `TestEvaluate_StaleResolveDoesNotLoseFire` (`internal/alert`): the design's stale-resolve test.
  - Evaluator A reads the candidates, with the CVE not matching, and pauses. A test double around `AlertRuleStore` blocks in `GetUnresolvedAlertEventCVEs` until released.
  - The CVE changes to match, and evaluator B records a fire with its payload. B's dispatcher is a double that blocks inside `Fanout` until released, then calls the real one.
  - A resumes and resolves B's event (the pre-existing race).
  - Before B's `Fanout` is released, change the CVE again through `merge.Ingest`, still matching but with a new score.
  - B's `Fanout` is released. B's alert is enqueued with its stored payload (the score B fired with), and the event's payload is null.
  - Control every step with channels; no sleeps.

Recovery tests moved here from the design's list, because they exercise this task's query and single-page recovery. Each is red first against Task 7's code unless marked.
- Recovery scan (`internal/store/notification_delivery_test.go`):
  - `TestOrphanedAlertEvents_ScanExclusions`, one database with an eligible control: it returns an owed open event older than the bound. It leaves out:
    - an event younger than the bound;
    - a resolved one;
    - a suspended org's;
    - a fanned-out event whose deliveries were then deleted (case 2: claim, then delete the delivery rows);
    - a fanned-out event appended to a batch created 10 minutes before its fire (case 1).

    It returns a lost event on a rule that has another recent delivery (case 4).
  - `TestOrphanedAlertEvents_PagesWithEqualTimestamps`: three owed events with the same `last_fired_at` (backdated to one value). With limit 2 and the cursor moved to the second row, the second page returns exactly the third, by ID order.
  - `TestOrphanedAlertEvents_LateAppendBoundary`: the design's late-append boundary case (design, "Tests", the late-append item).
    - **The case.** An event's transaction starts at T−2s and waits on locks. Its recording statement starts at T, which #324 made the event's fire time. The event is appended to an open debounce batch created at T−61s, which therefore lies between one minute before the transaction start (T−62s) and one minute before the statement start (T−60s). The batch then succeeds.
    - **Why it matters.** The old heuristic hides an event when some delivery on its rule has `created_at >= last_fired_at - 1 minute`. Measured from the transaction start, that holds and the event stays hidden. Measured from the statement start, it fails and the event is fanned out again (codex reproduced this on PostgreSQL 18). The new scan excludes the event because its payload is null.
    - Build it from fixed timestamps, not lock waits, because clock readings can tie or step back (`dev/testing-pitfalls.md` §16):
      1. Open a batch on the rule's channel with the claim (`FanOutAlertEvent`, zero debounce) of an earlier event on another CVE under the same rule. A newer event for the same CVE would hide the event under test from the old query for an unrelated reason.
      2. Record the event under test with a payload, and append it to that open batch with its own claim. Assert the batch's ID and its exact entries (both payloads).
      3. Fix the timeline. T is ten minutes before the database's `now()`, read once, which also puts the event past the recovery bound. Set the event's `first_fired_at` and `last_fired_at` to T and the batch's `created_at` to T − 61s. Keep T − 2s as the test's constant for the transaction start: nothing stores it.
      4. Assert the fixture in SQL on the stored values: `created_at > (T - 2s) - interval '1 minute'` and `created_at < last_fired_at - interval '1 minute'`. These are the two sides of the boundary, the old heuristic's two outcomes.
      5. Move the same batch to succeeded. Claim it with `TestDB.ClaimDeliveryWhenDue` (`internal/testutil/delivery_claims.go:58-76`), then `CompleteDelivery`. Assert the claimed ID is the batch's. No other delivery exists on the rule.
      6. The scan does not return the event.
    - Red first: on Task 7's code, the old query returns the event, because no delivery on the rule has `created_at >= last_fired_at - 1 minute`.
- End-to-end recovery (`internal/notify`, with the real `Dispatcher` and events recorded through `RecordAlertEvent` with payloads built by `store.NewCVESnapshot` from an ingested CVE):
  - `TestRecovery_LostFanoutRecoveredOnceWithFiredPayload`: record and backdate. Change the CVE through `ingestCVE` (a new score). One pass delivers the fire-time score. A second pass writes nothing.
  - `TestRecovery_LateAppendLeavesOneEntry`: the event's own fan-out appends to an open batch (design case 1). Then age the event to T, ten minutes before now, and set the batch's `created_at` to T minus ten minutes, so the old heuristic treats the event as orphaned. Two recovery passes leave exactly one entry for the CVE in the batch. This is red against Task 7, which appends it again.
  - `TestRecovery_EPSSOnlyRuleAfterNonEPSSChange`: an EPSS-only rule's fire whose fan-out was lost is aged past the bound. After a non-EPSS change to the CVE (a new severity through ingest), recovery sends it with the fire-time payload.
  - `TestRecovery_SuspendResolveUnsuspend`, red first: Task 7's `Fanout` ignores suspension and would deliver at step 1. The steps:
    1. The first fire's own fan-out, through the real dispatcher, finds the org suspended. It writes no delivery and leaves the payload.
    2. The event resolves while the org is suspended.
    3. After unsuspend, age the event and an eligible control (an owed open event on another rule).
    4. `OrphanedAlertEvents` returns the control and not the resolved event. A recovery pass sends only the control.
    5. Retention with a cutoff after the fire deletes the resolved event.

    This is the documented end of the recovery guarantee. Mutation: drop `AND ae.last_match_state` from the scan. The scan assertion must fail. The claim's own check would still stop the send.
- `TestRecovery_SupersededWithInvertedTransactionOrder` (`internal/notify`, writing through the store): the design's case (a) under "Supersession without time order", where writer B's transaction started earlier and waited. Writers A and B run through `tdb.AppStore`. The gate holders, the suspension statement and all polling use `tdb.DB()`. Adapt the gate sequence of `TestAlertEvent_FireTimesFollowWriteOrder` (`internal/store/alert_event_suspension_test.go:272-315`):
  1. Hold writer A (an unsuppressed reopen with payload P_A) before its recording statement.
  2. Start writer B, a fire at the CVE's newer, current hash, and confirm with `WaitForLockWait` that it waits on the feed lock.
  3. Release the holder that stopped A, and gate A after its reopen. Confirm A waits at that second gate.
  4. Queue `UPDATE organizations SET suspended_at = now()` for the org. It waits on A's share lock on the org row; confirm the wait.
  5. Release A. It commits, the suspension commits, and B reads the org as suspended and records a suppressed fire.

  Right after B commits, assert P_A is null and B's event is suppressed with no payload. A's own fan-out is never run (it is lost).

  Then unsuspend. Set A's and B's `first_fired_at` and `last_fired_at` all to one fixed time T before the recovery bound; the tie is deliberate. Age a second rule's owed, unsuperseded event (the control) as well. A recovery pass sends nothing for A and sends the control.

  Red first against Task 7: there, the old scan's `newer.last_fired_at > ae.last_fired_at` is false on the tie, so it returns A and Task 7's `Fanout` sends it.

Verification: `go test ./internal/store ./internal/alert ./internal/notify -count=1`, then `go build ./... && go vet ./...`. `cmd/cvert-ops/main.go` compiles unchanged, since it passes `*notify.Dispatcher`.

Commits: one green commit holds the production change, the interface change, the regenerated code and every caller and test adaptation the new signatures require: `feat(notify): fan out and recover alerts by claiming the stored payload`. The tests that are new rather than adapted may follow in later commits, each green.

## Phase 9 — Recovery traversal

**Execution Status:** ✅ SHIPPED 2026-12-14 — `56a51842`, `cd10078c`

### Task 9: cursor traversal

Design: "Recovery" (the traversal paragraph) and the traversal item of "Worker and dispatcher" under "Tests". The other recovery tests are in Task 8.

Files:
- `internal/notify/worker.go`: a traversal state on `Worker`, and `runRecovery`.
- `internal/notify/export_test.go`: an accessor for the traversal's state. Task 8 already added the setters for the page size, the bound source and the page source.
- `internal/notify/recovery_test.go` (Task 8 creates it): these tests.

**Order of work.** Task 8's `runRecovery` reads the bound and the first page from the zero cursor on every pass, through the seams Task 8 added. These tests are written against that behaviour and run red on it, then the traversal is implemented, then the state assertions are added:
1. Write the tests below with their behavioural assertions only: what each pass delivers, and which failures each pass logs. Give every pass its own fresh `CaptureLog`: one capture accumulates records, and `Logged` searches all of them (`export_test.go:118-167`). Run them on Task 8's code and see the tests marked red fail for the reason stated.
2. Implement the traversal (Change, below) and run them green.
3. Add the traversal-state accessor and each test's state assertions (active, bound, cursor after each pass), and run them green.

Change (step 2):
- `Worker` gains a field `recovery recoveryTraversal`, with `struct { active bool; bound time.Time; cursorTime time.Time; cursorID uuid.UUID }`. Only the recovery ticker's goroutine reads or writes it: `runRecovery` is called from the `Start` loop (`worker.go:146-147`) and from the test-only `RunRecoveryOnce` (`:186`). Say so in a comment, with no mutex.
- `runRecovery`:
  - When no traversal is active, start one: the bound comes from `w.recoveryBound`, the cursor is zero. If reading the bound fails, log it and return, with the traversal still inactive.
  - List one page (limit `w.recoveryPageSize`) through `w.orphanPage`, from the traversal's cursor. If that fails, log it and return; the traversal keeps its bound and cursor.
  - Call `RecoverFanout` for each row. Log each failure with `org_id` and `event_id`.
  - Move the cursor to the last row returned, whether its fan-out succeeded or not.
  - If the page has fewer rows than the limit, end the traversal, so the next pass starts a new one.

Tests in `internal/notify/recovery_test.go`.
- All events are owed and on rules with bound channels.
- Each event's `first_fired_at` and `last_fired_at` are set to a distinct fixed offset from one anchor, the database's `now()` read once per test. Events "in the order listed" get increasing offsets, one minute apart. Equal times would leave the order to random UUIDs, and codex saw it change between runs.
- Events are aged past every bound in use, except where a test places them between two bounds on purpose.
- A fan-out fails through a test-only trigger on `notification_deliveries` that raises for one channel's ID.
- `TestRecovery_ContinuesPastFailingPage`, red.
  - Setup: page size 2. F1 and F2 fail, on rule R1's channel, and are aged to sort first. E3, on rule R2, is aged to sort last.
  - Pass 1 logs a failure for F1 and for F2.
  - Pass 2 delivers E3 and logs no failure.
  - Red on Task 8: its pass 2 reads [F1, F2] again, fails both, and never reaches E3.
- `TestRecovery_ShortPageRestarts`, red. The page size is 2, and E1, E2, E3 sort in that order. E1 fails.
  - Pass 1 logs E1's failure and delivers E2.
  - Pass 2 delivers E3 and logs no failure.
  - Drop the trigger.
  - Pass 3 delivers E1.

  Red on Task 8: its pass 2 reads [E1, E3] and logs E1's failure again. State assertions (step 3):
  - after pass 1, active, with the cursor at E2;
  - after pass 2, inactive;
  - after pass 3, inactive, because its page was short.
- `TestRecovery_UnsuspendedOrgBehindCursorRecoveredNextTraversal`, red. The page size is 1. E1, the oldest, belongs to org X, which is suspended. E2 and E3 belong to org Y.
  - Pass 1 delivers E2.
  - Unsuspend X.
  - Pass 2 delivers E3.
  - Pass 3 delivers nothing, so E1 is still owed.
  - Pass 4 delivers E1.

  Red on Task 8: its pass 2 delivers E1. State assertions (step 3): the cursor after passes 1 and 2, and inactive after pass 3.
- `TestRecovery_KeepsBoundForWholeTraversal`, red. The bound source returns a bound one hour before the database's `now()` on its first call, and the real bound (`store.AlertRecoveryBound`) on later calls. This uses no wall-clock timing (`dev/testing-pitfalls.md` §16).
  - Setup: page size 1, offsets from the anchor:
    - O1 at −121 minutes and O2 at −120 minutes, before the first bound;
    - N1 at −32, N2 at −31 and N3 at −30 minutes, between the two bounds. This is the deliberate exception to aging past every bound.
  - Passes 1 and 2 deliver O1 and O2. Pass 3 delivers nothing.
  - Pass 4 delivers N1.

  Red on Task 8: it calls the bound source on every pass, so its pass 3 delivers N1. Mutation, after step 2: read the bound on every pass. The test must fail. The bound assertions go through the page-source seam (a recording wrapper around the real page source): passes 1 to 3 pass the same bound, and pass 4 passes the real, later bound. State assertion (step 3): inactive after pass 3. The stored bound of an inactive traversal is unspecified, so do not assert it. **Verify first** (round 4 repair, not re-reviewed): confirm the page-source wrapper records the bound of every call, and that the bound-reread mutation fails the test.
- `TestRecovery_BoundReadErrorLeavesTraversalInactive`, *characterization* in its behaviour. Task 8 also logs the error and attempts nothing.
  - Setup: one owed event, and a bound source that fails on its first call.
  - Pass 1 logs the error and delivers nothing.
  - Pass 2, with the source restored, delivers the event.

  State assertion (step 3): inactive after pass 1. Mutation, after step 2: mark the traversal active before reading the bound. Pass 2 then lists with a zero bound and delivers nothing, so the test must fail.
- `TestRecovery_PageReadErrorKeepsCursor`, red.
  - Setup: page size 2. F1 fails; F1, E2 and E3 sort in that order. The page source delegates to the real one, except that it fails on its second call.
  - Pass 1 logs F1's failure and delivers E2.
  - Pass 2 logs the page error.
  - Pass 3 delivers E3 and logs no failure for F1.

  Red on Task 8: its pass 3 starts from the zero cursor and logs F1's failure again. State assertion (step 3): the bound and cursor after pass 2 are those after pass 1.

Verification: `go test ./internal/notify -count=1`.

Commit: `feat(notify): recovery traverses owed fan-outs with a cursor`.

After Phases 5–9, review the batch once from a perspective no single task applied: lock order across the claim, the writers, retention and the delivery worker, with one wait-for graph drawn from the code as written. Run further rounds only while the previous round produced material findings, and stop when one produces none. A round run to reach a count, after findings have stopped, manufactures them, and a manufactured finding is the same defect as a suppressed one.

## Phase 10 — Docs

**Execution Status:** ✅ SHIPPED 2026-12-14 — `c20fb0e4`

### Task 10: docs

Design: "Docs". Each edit changes only the sentences that describe the changed behaviour, with no history wording ("previously", "now uses", "replaces").

- `PLAN.md` §11.2: the Guarantee (from the design's "Guarantee" section) and orphan recovery from the stored payload.
- The upgrade requirement (design, "Schema", last bullet), in `PLAN.md` §11.2 and in the PR body:
  - stop every `serve` and `worker` process before migrating, and start only upgraded binaries;
  - existing events get a null payload and are not backfilled, so recovery never sends them;
  - an old binary would write events without a payload, which recovery never selects.
- `PLAN.md` §10.4:
  - the page upsert's internal `RETURNING` feeds supersession, while its result stays a count of rows inserted or reopened;
  - a fire with delivery enabled stores its payload for fan-out.
- `CLAUDE.md` and `AGENTS.md`, keeping the two in sync:
  - in "Notification delivery", replace the fan-out bullet ("`sync.WaitGroup` with independent per-channel error recording; never `errgroup`") with the distinction the design makes: the enqueue of an event's deliveries is one transaction over its channels in channel-ID order, and each channel's delivery attempts stay independent jobs (the worker `continue`s on one channel's failure);
  - in "Alert evaluation", add to the `alert_events` bullet that `RecordAlertEvent` stores the fire's payload and that a fire at the CVE's current hash retires superseded payloads.
- `dev/testing-pitfalls.md` §14, "Fan-out error independence": align it with the same distinction.
- `dev/implementation-pitfalls.md`, existing text that becomes false:
  - NOTIFY-26 (`:2225`) says recovery compares `last_fired_at` to decide which fire is newer. It should say a fire at the CVE's current hash retires superseded payloads, and that recovery sends only owed payloads.
  - The fan-out checklist line (`:2238`) requires independent per-channel fan-out with `sync.WaitGroup`. Qualify it: the enqueue of an event's deliveries is one transaction, and the independence applies to each channel's outbound delivery attempts.
- `dev/implementation-pitfalls.md`: a new entry, `NOTIFY-27`, or the next free number after merging `dev`. It covers inferring a fan-out from delivery timestamps: debounce appends keep `created_at`, retention deletes deliveries first, and the check was per rule. Its fix is the payload claimed with the deliveries. Add a checklist line.
- `dev/plans/2026-12-13-org-suspension-design.md`, "Out of scope": mark the orphan-recovery entry done, pointing to this plan.
- The design's status line: implemented, with this plan's path.
- `docs/handoffs/2026-12-14-alert-fanout-implementation-handoff.md`: final state.

Commit: `docs: alert fan-out recorded on the event`.

## Before the PR

1. `git fetch origin && git merge origin/dev`. Resolve conflicts by taking `dev`'s structural changes and reapplying this branch's semantics (CLAUDE.md, "Worktree PR safety"). Never rebase.
2. Codex code review: up to 3 rounds of gpt-6.3-astra, in one codex session (Sam's standing rule). Apply valid findings. List every finding not fixed under "Not addressed (for Sam)" in the PR body.
3. Message the test-suite audit session (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`), then run `go test ./... -count=1 -timeout=600s 2>&1 | tee <log>` with `web/dist` present, and `golangci-lint run --allow-parallel-runners`.
4. `git diff origin/dev --stat`: no unexpected deletions.
5. Push. Open the PR to `dev`. Report to the coordinator (`local_8ebba107-944d-4e12-920a-8206da546f6b`) with the PR link, the head SHA and `Full suite: passed at <sha>`. Do not merge: Sam decides merges.

6. After Sam merges the PR, send the test-suite audit session one line, so it releases its claim on these files.

## Files this PR changes

The test-suite audit session has claimed these files for this PR. Its claim is recorded in its `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, so its sessions leave these files alone until the PR is on `dev`. If a task adds a file not listed here, the controller adds it below and messages that session. PR 3 does **not** change `internal/testutil`.

- Migrations: `migrations/000074_alert_events_fanout_payload.{up,down}.sql`, `migrations/alert_events_fanout_payload_test.go`, `migrations/alert_events_feed_seq_test.go` (call signature only).
- Store:
  - `internal/store/queries/{alert_rules,alert_rule_channels,notification_deliveries,retention}.sql` and their generated files, plus `internal/store/generated/models.go`;
  - `internal/store/{alert_rule,notification_delivery,cve_snapshot}.go`;
  - tests `internal/store/{alert_rule,alert_event_activation,alert_event_suspension,alert_event_feed,alert_event_expand,alert_event_fanout,cve_snapshot,notification_delivery,retention}_test.go`.
- Alert:
  - `internal/alert/evaluator.go`;
  - tests `internal/alert/{evaluator,activation_page,org_suspension,resolution_notification,reopen_event,match_inputs_recheck,watchlist_cve,late_binding,package_match,fanout_payload}_test.go`.
- Notify:
  - `internal/notify/{dispatcher,worker}.go`;
  - tests `internal/notify/{dispatcher,resolution,worker,testhelpers,export,recovery}_test.go`.
- Merge: `internal/merge/pipeline.go`.
- API tests (call signature only): `internal/api/{alert_events,alert_events_feed,alert_events_expand}_test.go`.
- Docs: `PLAN.md`, `CLAUDE.md`, `AGENTS.md`, `dev/implementation-pitfalls.md`, `dev/testing-pitfalls.md`, `dev/plans/2026-12-13-org-suspension-design.md`, the design, this plan, the handoff, `dev/implementation-log/*`.
