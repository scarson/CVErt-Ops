# Store tests that a broken implementation passes, and direct store tests

> **Date:** 2026-12-14
> **Branch:** `claude/store-direct-tests-paginated-lockout`
> **Plan:** `dev/plans/2026-12-14-store-direct-tests-paginated-lockout-plan.md`
> **Campaign:** test-suite audit 2026-12-14, units U-store-5 and the first part of U-store-7 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`)

## What was built

| Change | Files | Description |
|---|---|---|
| Bypass test that can fail | `internal/store/store_test.go` | `TestWithBypassTx_SetsSessionVar` now also reads an `org_members` row through the app role (`AppStore.GetOrgMemberRoleAndStatus`), which only `app.bypass_rls` makes visible. The old superuser call stays. |
| Fail-closed test that can fail | `internal/store/org_tx_test.go` | `TestOrgTx_FailClosed` checks its membership setup, asserts the superuser sees the row before asserting the app role sees none, and adds a positive control: with `app.org_id` set, the same connection sees the row. |
| Read-backs | `internal/store/ai_test.go`, `notification_channel_test.go`, `mfa_test.go` | Four AI tests read back token totals and request-log rows; the idempotent channel delete reads back `deleted_at`; the concurrent recovery-code test records both errors. |
| Direct tests for nine methods | `internal/store/admin_list_test.go`, `feed_fetch_log_page_test.go`, `cve_version_ranges_test.go`, `auth_lockout_test.go` | `AdminListOrgs`, `AdminListUsers`, `AdminListDeliveries`, `AdminListAuditEntries`, `ListFeedFetchLogsPaginated`, `GetCVEVersionRanges`, `RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState`: keyset pages with a tie on the sort time, filters alone and combined, page limits, the aggregate and returned fields, and the lockout threshold, lock, reset and unknown-email contract. |

No production file changed.

## Key implementation decisions

- **Sort times are set with SQL after each insert** (`created_at`, `suspended_at`, `locked_at`), and expected orders are computed from them, with ties broken by UUID bytes as Postgres does. Database clock readings from separate transactions are not ordered (testing-pitfalls section 16).
- **The admin and feed list methods are called through `AppStore`**, so a regression in the RLS bypass of their transactions fails the tests; the superuser store would hide it.
- **Each lockout subtest sets its own starting state**, so each proves its case when run alone.

## Gotchas discovered

- `notification_deliveries` requires `last_error` and `last_error_for_org` to be set together (constraint `notification_deliveries_last_error_pair`), and `users` allows one site admin (`users_single_site_admin`).
- A generated sqlc query can be broken for a break test by editing its SQL string in `internal/store/generated/*.sql.go`; removing a parameter from the SQL leaves it untyped, so a break test changes an operator instead.
- A mutation of an RLS policy in a migration file reaches the tests, because the template database is migrated from the embedded `migrations/` on the binary's first `NewTestDB`.

## Quality checks

- Targeted tests: 58 distinct cases (the eight changed tests and 50 new cases), all passing. The first run (`runs/store-data/20261214T074457Z-store-data-u5-direct-first.jsonl`) recorded 53 cases because `TestAdminListDeliveries` stopped at setup before its five subtests; its rerun after the setup fix (`20261214T074603Z-store-data-u5-deliveries.jsonl`) passed the parent and all five. After the PR review the changed tests ran again (`20261214T080214Z-store-data-u5-review-fixes.jsonl`, then `20261214T080238Z-store-data-u5-users-fix.jsonl` for `TestAdminListUsers`, whose first setup hit the one-site-admin constraint).
- Midnight edge: the two token tests seed and update a counter keyed by `CURRENT_DATE` in separate transactions; `onOneDatabaseDate` repeats the sequence once, with a new org, if the database date changed during it.
- Break tests: 14 mutations in four runs, every targeted test red, every file restored with `git checkout --` (PR body lists each).
- Case set of the eight changed tests: identical to the baseline, all pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
