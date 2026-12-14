# Store tests a broken implementation passes, and direct tests for paginated, filtered and lockout methods: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev` covering two units: U-store-5 (Phase 0) and the nine direct store tests (Phases 1 to 3).

**Goal:** (1) Strengthen the `internal/store` tests that a broken implementation passes (findings SD-10 and SD-11 of `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`), starting with the two tenant-isolation tests. (2) Add direct `internal/store` tests for nine public `*store.Store` methods that today have no direct test in `internal/store` (HTTP tests in `internal/api` reach them; one of them, `GetLoginLockoutState`, is also called directly by `internal/api/auth_mfa_lockout_test.go:208-214`): `AdminListOrgs`, `AdminListUsers`, `AdminListDeliveries`, `AdminListAuditEntries`, `ListFeedFetchLogsPaginated`, `GetCVEVersionRanges`, `RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState` (`dev/testing-pitfalls.md` section 7, "Direct tests for every public store method"), in new test files. No production file changes. Phase 0 adds assertions to existing tests and removes none.

**Architecture:** Each test gets its own database from `testutil.NewTestDB` and runs in parallel. Setup goes through store methods; timestamps that a test orders by (`created_at`, `started_at`) are set explicitly with SQL on the superuser connection after the insert, because database clock readings are not ordered across transactions (testing-pitfalls section 16). Every multi-row assertion compares exact ID lists, and every case of a table is a named `t.Run` subtest.

**Tech Stack:** Go 1.27, `testing` with `t.Fatalf`/`t.Errorf` (the style of most `internal/store` test files), `internal/testutil` (`NewTestDB`, `MustCreateOrg`, `MustCreateUser`), package-local helpers already in `internal/store` tests (`mustCreateAlertRule`, `mustCreateNotificationChannel`, `ingestPatch`).

**Source of the decision:** `dev/test-suite-audits/2026-12-14/inventory-internal-store.md` section 4 (SD-10, SD-11, unit U-store-5) and section 6 (unit U-store-7, first PR); both assigned by the orchestrator (Sam away overnight) and recorded in `dev/test-suite-audits/2026-12-14/DECISIONS.md`. The orchestrator ordered U-store-5 first and the nine direct tests fifth; this plan joins them in one PR because the nine tests were already written when the order arrived, and a plan may cover two or three small units (orchestrator's instruction).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 3, STATUS OK). `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents, and section 8 names Astra as the plan reviewer. Phase 0 was added after that round and is reviewed with the PR.
**Overall:** 5/5 phases shipped; PR #356 merged to `dev` at `06c1b813` on 2026-12-14.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 0 — Tests a broken implementation passes (U-store-5) | ✅ Shipped | `a66c0013`, `51496950` | PR #356 merged at `06c1b813` |
| 1 — Admin list methods | ✅ Shipped | `a66c0013`, `51496950` | same PR |
| 2 — Feed fetch logs and CVE version ranges | ✅ Shipped | `a66c0013`, `51496950` | same PR |
| 3 — Login lockout methods | ✅ Shipped | `a66c0013` | same PR |
| 4 — Verification and PR | ✅ Shipped | `51496950` | targeted runs, break tests, lint, Astra review (turn 4) |

### Deviations
- Phase 0 added after the plan review: the orchestrator ordered U-store-5 first after the nine-method tests were written (Goal and Phase 0).
- Task 1.2: user 2 carries the forced-reset flag only, because `users_single_site_admin` allows one site admin (PR review finding: a scan swapping the two flags must show).
- Task 3.1: independent starting state per subtest and four break tests, from the plan review (task text).

### Discoveries
- Five public store methods have no production caller (`AdminUpdateOrgTier`, `AdminSuspendOrg`, `AdminUnsuspendOrg`, `GetSCIMGroupByDisplayName`, `ListCVEs`): flagged to Sam in `inventory-internal-store.md` section 6.
- `GetCVEVersionRanges` reads through `s.q` with no transaction helper (`internal/store/cve.go:86-97`); the tables are global, so no RLS is skipped. Flagged only.

## Rules for every task

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` (this project keeps it under `dev/`, not `docs/pitfalls/`), sections 7, 10 and 16.

These methods already exist, so "write failing test → implement" becomes **write the test → run it green → break the method once → watch the test go red → restore with `git checkout -- <file>`** (CAMPAIGN.md section 7, break test). Quote the failing line in the PR body. After restoring, run `git status --short` and confirm the production file is clean before the next step.

Test-run discipline (CAMPAIGN.md section 4): run only the named tests, with `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/store --run <TestName> ... --label store-data-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`. Never `go test` directly, never the whole package. `ENV_FAIL`: rerun that one call once; if it fails again, stop and report.

BEFORE marking a task complete:
1. Review the tests against `dev/testing-pitfalls.md`.
2. Run the task's tests through `test-targeted` and confirm `STATUS: PASS` with the expected `CASES` count.
3. If an assertion races or fails nondeterministically, fix it with deterministic setup (explicit timestamps, explicit IDs), NOT by weakening or removing the assertion. If that cannot make it pass reliably, STOP and record it under Discoveries.

Every file starts with two `// ABOUTME: ` lines. `package store_test`. Every top-level test calls `t.Parallel()` and `testutil.NewTestDB(t)`. Setup errors are checked (`t.Fatalf("setup: ...")`), never discarded. Do NOT add helpers to `internal/testutil` (owned by the `infra` session). Do NOT change any existing test file or any production file.

Shared fixed times: use `base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)` and offsets from it; set them with `tdb.DB().ExecContext(ctx, "UPDATE <table> SET <col> = $1 WHERE id = $2", ...)` on the superuser connection. Compare returned times with `Equal`, not `==`.

## Phase 0 — Tests a broken implementation passes (U-store-5)

**Execution Status:** ✅ SHIPPED at `a66c0013` and `51496950` on 2026-12-14 (PR #356 merged at `06c1b813`)

Held files left out (CAMPAIGN.md section 3; open PRs of other sessions): `alert_event_expand_test.go` (PR #335) and `alert_rule_test.go` (fan-out work), so `TestListAlertEvents_NoExpandLeavesContextNil`, `TestListAlertEvents_ExpandRuleDeletedRule` and `TestUpdateAlertRuleRun_WithError` wait. `TestExecuteDSLQuery_NegativeLimitClamped` (`dsl_executor_test.go`) belongs to U-store-2. Each change below adds assertions; none removes or loosens one. Each needs a break test.

### Task 0.1 — `TestWithBypassTx_SetsSessionVar` (`internal/store/store_test.go:19-31`)

Today it calls `HasPendingOrRunningJob` through the superuser pool, which ignores RLS, so it passes whatever `withBypassTx` sets. Keep that call and add: seed an org, a user and a membership (error checked), then `AppStore.GetOrgMemberRoleAndStatus(ctx, org, user)` must return a non-nil row with role `admin`. That method reads `org_members` in `withBypassTx` and returns nil when RLS hides the row (`internal/store/org.go:203-220`), so the app role can see the row only through the bypass.

Break test: delete the `SET LOCAL app.bypass_rls = 'on'` statement in `withBypassTx` (`internal/store/store.go:78-81`); the new assertion must fail. Restore with `git checkout -- internal/store/store.go`.

### Task 0.2 — `TestOrgTx_FailClosed` (`internal/store/org_tx_test.go:49-73`)

Today it discards the `CreateOrgMember` error and never checks that a row exists, so a failed setup passes. Check the error; assert the superuser sees exactly one `org_members` row for the org before the fail-closed query; keep the fail-closed assertion; then, on the same app-role connection, inside a transaction with `set_config('app.org_id', <org>, true)`, assert the app role sees the one row (a positive control: the zero comes from the policy, not from a role that reads nothing).

Break test: change the `org_members` RLS policy so that it admits every row (the latest `ALTER POLICY org_isolation ON org_members` in `migrations/000051_rls_empty_org_setting.up.sql`, `USING (...)` replaced by `USING (true)`). The template database is migrated from the worktree's `migrations/` on the test binary's first `NewTestDB`, so the change reaches the test; the fail-closed assertion must fail. Restore with `git checkout -- migrations/000051_rls_empty_org_setting.up.sql`.

### Task 0.3 — AI usage and request log tests (`internal/store/ai_test.go`)

`TestUpdateAIUsageTokens` (`:102-127`), `TestUpdateAIUsageTokens_AppStoreRLS` (`:566-...`), `TestInsertAIRequestLog` (`:389-448`) and `TestInsertAIRequestLog_AppStoreRLS` (`:670-...`) assert only `err == nil`. Add two file-local helpers that read through the superuser connection: `aiTokenTotals` (`input_tokens`, `output_tokens` of `ai_usage_counters` for an org and feature) and `aiRequestLogRows` (feature, input hash, status, error type, cache hit and token counts of `ai_request_log` for an org, ordered by input hash). Assert the accumulated totals (300 and 200; 100 and 50) and the exact rows inserted. Replace the comment at `:124-125` ("No direct way to read tokens from store methods, but if no error, the update succeeded"), which the read-back makes false.

Break test: change `input_tokens = input_tokens + $3` to `input_tokens = $3` in the generated `UpdateAIUsageTokens` SQL (`internal/store/generated/ai_usage.sql.go`); `TestUpdateAIUsageTokens` must fail.

### Task 0.4 — `TestSoftDeleteNotificationChannel_Idempotent` (`internal/store/notification_channel_test.go:704-721`)

After the two deletes, read `deleted_at IS NOT NULL` for the channel and assert true. Break test: make the generated soft-delete statement a no-op (for example its `SET deleted_at = now()` to `SET deleted_at = deleted_at`); the test must fail.

### Task 0.5 — `TestRecoveryCode_ConcurrentConsumption` (`internal/store/mfa_test.go:510-550`)

Record both `VerifyRecoveryCode` errors and assert both are nil (the losing call finds no unused code and returns false with no error, `internal/store/mfa.go:263-300`). The existing exactly-one-true and nine-remaining assertions stay. Break test: not needed beyond the existing ones, since the change adds an error check; state that in the PR body.

## Phase 1 — Admin list methods

**Execution Status:** ✅ SHIPPED at `a66c0013` and `51496950` on 2026-12-14 (PR #356 merged at `06c1b813`)

New file: `internal/store/admin_list_test.go`. ABOUTME: "Direct tests for the site admin list methods: organizations, users, deliveries and audit entries." / "Covers keyset pagination with ties on created_at, filters, and the aggregate columns."

The four methods share one keyset contract: rows ordered by `created_at DESC, id DESC`, a page of at most `limit` rows, and a cursor `(afterTime, afterID)` that returns rows strictly after it in that order (`(created_at, id) < (cursor)`). Each test therefore seeds rows where two share one `created_at`, so the `id` tie-break is exercised.

### Task 1.1 — `TestAdminListOrgs`

Source: `internal/store/admin_org.go:30-87`.

Setup: four orgs (`MustCreateOrg`) A, B, C, D, and a soft-deleted fifth org E. Set `created_at`: A = base+3h, B = base+2h, C = base+2h (tie with B), D = base+1h, E = base+4h; set E's `deleted_at` with SQL. Members: two users in A (`CreateOrgMember`, error checked), with `users.last_login_at` set by SQL to base+10h and base+11h; no members in B.

Expected order: A, then B and C in `id DESC` order (compute it in the test from the two UUIDs, `bytes.Compare` on `id[:]` matching Postgres uuid ordering), then D. E never appears.

Subtests:
- `first_page`: `AdminListOrgs(ctx, nil, nil, 2)` returns exactly the first two IDs of the expected order.
- `next_page_after_tie`: cursor = (created_at, id) of the second row of the expected order; returns exactly the rest, without repeating a row.
- `all_rows`: limit 10 returns the four IDs in the expected order, E absent.
- `aggregates`: for A, `MemberCount` = 2 and `LastActivityAt` equals base+11h; for B, `MemberCount` = 0 and `LastActivityAt` nil.
- `cursor_needs_both_parts`: `afterTime` set and `afterID` nil returns the full first page (the method applies the cursor only when both are set, `admin_org.go:52-54`).

Break test: change `(o.created_at, o.id) < (?, ?)` to `<=` in `admin_org.go:53`; `next_page_after_tie` must fail (it repeats the cursor row).

### Task 1.2 — `TestAdminListUsers`

Source: `internal/store/admin_user.go:32-89`.

Setup: four users U1..U4 (`MustCreateUser`), `created_at` U1 = base+3h, U2 = U3 = base+2h, U4 = base+1h. U1 is a member of two orgs, U2 of one. Set U1's `locked_at`, `disabled_at` and `force_password_reset = true`, and `last_login_at`, with SQL.

Subtests: `first_page` (limit 2), `next_page_after_tie`, `all_rows` (exact order), `fields` (U1's `OrgCount` = 2, `LockedAt`, `DisabledAt`, `LastLoginAt` equal what was set, `ForcePasswdReset` true; U4's `OrgCount` = 0 and nil times), `cursor_needs_both_parts`.

Break test: change `"u.id DESC"` to `"u.id ASC"` in the `OrderBy` in `admin_user.go:51`, which reverses the tied pair for certain (dropping the tie-break would leave the order to chance); `all_rows` must fail.

### Task 1.3 — `TestAdminListDeliveries`

Source: `internal/store/admin_delivery.go:36-94`.

Setup: two orgs; in org 1 two rules and one channel, in org 2 one rule and one channel (`mustCreateAlertRule`, `mustCreateNotificationChannel`). `UpsertDelivery(ctx, org, rule, channel, payload, 0)` once per (rule, channel) pair, giving three deliveries D1, D2 (org 1), D3 (org 2). Read their IDs back with `SELECT id, rule_id FROM notification_deliveries` on the superuser connection. Set `created_at` D1 = base+3h, D2 = D3 = base+2h; set D2's `status` to `'failed'` and `last_error` to a known string with SQL (allowed: `pending`, `processing`, `succeeded`, `failed`, `cancelled`; `migrations/000017_create_notification_tables.up.sql:73-74`).

Subtests: `all_orgs` (empty status, limit 10: exact ID order, includes org 2's delivery), `status_filter` (`"failed"` returns only D2, with `LastError` as set), `status_filter_no_match` (`"cancelled"`, an allowed status no row has, returns an empty, non-nil slice), `pagination` (limit 1, then a cursor from each returned row until empty: the concatenation equals the full order), `cursor_needs_both_parts`.

Break test: remove the `status` `Where` in `admin_delivery.go:51-53`; `status_filter` must fail.

### Task 1.4 — `TestAdminListAuditEntries`

Source: `internal/store/admin_system.go:29-80`, SQL `internal/store/queries/admin_system.sql:4-16`.

Setup: two orgs, two actor users. `InsertAuditEntry` five rows with distinct `(org, actor, entity_type, action)` combinations, actions from the allowed set (`create`, `update`, `delete`, `revoke`, `add`, `remove`, `bind`, `unbind`, `update_domains`; migration `000041_audit_log_expand_actions.up.sql`). Read the IDs back by `entity_id` (give each a unique `EntityID`). Set `created_at` so two rows tie.

Subtests (each asserts the exact ID list in `created_at DESC, id DESC` order): `no_filters`, `org_filter`, `entity_type_filter`, `action_filter`, `actor_filter`, `combined_filters` (org and action), `page_size` (2), `cursor_after_tie`, and `fields` (one row's `ActorEmail`, `EntityName`, `Success`, `NewState` round-trip).

Break test: in `queries/admin_system.sql` the generated code is what runs, so mutate `internal/store/generated/admin_system.sql.go`: change the cursor comparison `<` to `<=` in the generated SQL string; `cursor_after_tie` must fail. Restore with `git checkout -- internal/store/generated/admin_system.sql.go`.

After completing this group:
Review the batch once, from a perspective the individual tasks did not apply (for example: could any test pass on a method that returns every row, or that ignores the limit?). Run further rounds only while the previous round produced material findings; stop when one produces none.

## Phase 2 — Feed fetch logs and CVE version ranges

**Execution Status:** ✅ SHIPPED at `a66c0013` and `51496950` on 2026-12-14 (PR #356 merged at `06c1b813`)

### Task 2.1 — `TestListFeedFetchLogsPaginated`

New file: `internal/store/feed_fetch_log_page_test.go`. Source: `internal/store/feed.go:215-235`, SQL `internal/store/queries/feed.sql:41-50`.

Setup: `InsertFeedFetchLog` four rows for feed `"nvd"` with `StartedAt` base+3h, base+2h, base+2h (tie), base+1h, and one row for feed `"kev"` at base+5h. The insert takes `StartedAt` directly, so no SQL update is needed; keep the returned IDs.

Subtests: `feed_filter` (limit 10 returns only the four `nvd` IDs in `started_at DESC, id DESC` order), `first_page` (limit 2), `next_page_after_tie`, `other_feed` (`"kev"` returns its one row), `unknown_feed` (empty), `fields` (one row's `Status`, `ItemsFetched`, `EndedAt` round-trip).

Break test: change `WHERE feed_name = $1` in `internal/store/generated/feed.sql.go` (the generated `ListFeedFetchLogs` string) to `WHERE feed_name <> $1` (removing `$1` would leave the parameter untyped); `feed_filter` must fail.

### Task 2.2 — `TestGetCVEVersionRanges`

New file: `internal/store/cve_version_ranges_test.go`. Source: `internal/store/cve.go:86-97`, SQL `internal/store/queries/cves.sql:309-319`.

Setup through the merge pipeline (`ingestPatch`, `internal/store/check_test.go:32`; testing-pitfalls section 7: no raw CVE inserts): CVE X from `"nvd"` with three `CPEMatches`: two vulnerable with different `CPENormalized`, one `Vulnerable: false` (a running-on platform); and CVE X from `"mitre"` with two `CNAAffected` entries (different vendor/product). CVE Y from `"nvd"` with one vulnerable CPE match. Before writing assertions, confirm with one green run that the merge stores CNA entries from the MITRE source (`internal/merge/version_ranges_integration_test.go:145-190` shows the sources that store them); if it does not, use the source that test uses and record the change under Deviations.

Subtests: `vulnerable_matches_only` (X returns exactly the two vulnerable matches, ordered by `cpe_normalized`, the running-on match absent), `cna_affected` (X returns both entries in `vendor, product` order), `other_cve_not_included` (Y's match is not in X's result and X's are not in Y's), `unknown_cve` (returns two empty slices and no error).

Break test: remove `AND vulnerable` from the generated `GetCVEVulnerableCPEMatches` SQL string in `internal/store/generated/cves.sql.go`; `vulnerable_matches_only` must fail.

After completing this group:
Review the batch once from a perspective the tasks did not apply. Stop when a round finds nothing material.

## Phase 3 — Login lockout methods

**Execution Status:** ✅ SHIPPED at `a66c0013` and `51496950` on 2026-12-14 (PR #356 merged at `06c1b813`)

New file: `internal/store/auth_lockout_test.go`. ABOUTME: "Direct tests for the login lockout store methods: failure counting, the lock at the threshold, and the reset." / "The lockout manager in internal/api relies on sql.ErrNoRows for unknown emails."

Source: `internal/store/auth.go:318-370`, SQL `internal/store/queries/auth.sql:89-106`. Contract the caller relies on (`internal/api/lockout.go:46-113`): an unknown email makes `RecordLoginFailure` and `GetLoginLockoutState` return an error for which `errors.Is(err, sql.ErrNoRows)` holds; the manager lowercases emails before calling.

### Task 3.1 — `TestLoginLockout`

Each subtest creates its own user and sets its starting `failed_login_count` and `locked_at` with SQL, so every subtest proves its case when run alone (review: a chain of subtests on one user lets a no-op reset pass when run alone). Lock times are a fixed value set with SQL, so no check compares two transactions' `now()`.

Subtests:
- `failures_below_threshold_count_up`: threshold 3, from 0; two calls return `FailedCount` 1 then 2 and `LockedAt` nil; `GetLoginLockoutState` agrees after each.
- `failure_at_threshold_locks`: from 2; the third call returns `FailedCount` 3 and a non-nil `LockedAt`; `GetLoginLockoutState` returns the same count and `LockedAt`.
- `failure_after_lock_keeps_lock_time`: from 3 and a fixed lock time; the call returns 4 and the same lock time (`COALESCE(locked_at, now())`), and so does `GetLoginLockoutState`.
- `raised_threshold_keeps_existing_lock`: from 3 and a fixed lock time, threshold 10; the call returns 4 and keeps the lock (the SQL's `ELSE locked_at` branch).
- `threshold_one_locks_on_first_failure`: threshold 1; the first call locks.
- `success_resets_only_that_user`: users A and B both locked; `RecordLoginSuccess(A)` resets A to 0 and unlocked and leaves B locked with its count.
- `failure_counts_only_that_user`: a failure for A leaves B at 0 and unlocked.
- `unknown_email`: `RecordLoginFailure` and `GetLoginLockoutState` return errors with `errors.Is(err, sql.ErrNoRows)`; `RecordLoginSuccess` returns nil; an existing locked user is unchanged afterwards.

Break tests, each in the generated SQL of `internal/store/generated/auth.sql.go`: (1) `>=` to `>` in `RecordLoginFailure`; `failure_at_threshold_locks` must fail. (2) `COALESCE(locked_at, now())` to `now()`; `failure_after_lock_keeps_lock_time` must fail. (3) `locked_at = NULL` to `locked_at = locked_at` in `RecordLoginSuccess`; `success_resets_only_that_user` must fail. (4) `SELECT failed_login_count` to `SELECT failed_login_count + 1` in `GetLoginLockoutState`; `failures_below_threshold_count_up` must fail.

After completing this group:
Review the batch once from a perspective the tasks did not apply. Stop when a round finds nothing material.

## Phase 4 — Verification and PR

**Execution Status:** ✅ SHIPPED at `a66c0013` and `51496950` on 2026-12-14 (PR #356 merged at `06c1b813`)

1. Run all new and changed tests in one `test-targeted` call (the Phase 0 tests by name plus `--run TestAdminListOrgs --run TestAdminListUsers --run TestAdminListDeliveries --run TestAdminListAuditEntries --run TestListFeedFetchLogsPaginated --run TestGetCVEVersionRanges --run TestLoginLockout`). `STATUS: PASS`; record `CASES` and the log path.
2. `test-targeted cases --log <log>` for the PR body's case list (the nine-method tests are new; the Phase 0 tests keep their names, and their before-and-after case sets come from a run on `origin/dev` and a run on the branch, compared with `test-targeted diff-cases`).
3. `golangci-lint run --allow-parallel-runners ./internal/store/...` clean.
4. `git status --short` shows only the four new test files, the five existing test files of Phase 0 (`store_test.go`, `org_tx_test.go`, `ai_test.go`, `notification_channel_test.go`, `mfa_test.go`), this plan and the implementation-log entry; `git diff origin/dev --stat` shows no other file.
5. Implementation-log entry in `dev/implementation-log/` (naming in its README).
6. Astra review of the diff (at most three rounds, CAMPAIGN.md section 10), valid findings fixed before each resend.
7. Commit, push, open the PR to `dev` titled `test(store): direct tests for admin lists, feed fetch logs, version ranges and lockout`. The body carries: runner status lines and log paths, the case list, each break test's mutation and failing line, the Astra review result, the lint result, and a note that the new tests sort into both CI store shards (`TestA...` into `^Test[A-I]`, `TestG...`, `TestL...` into `^Test[J-Z]` for `TestL`/`TestList`, `TestG` into `[A-I]`).
