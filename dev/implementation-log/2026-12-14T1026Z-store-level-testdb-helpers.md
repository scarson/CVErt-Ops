# Store-level TestDB helpers

**Date:** 2026-12-14
**Branch:** `claude/test-audit-store-helpers`
**Plan:** `dev/plans/2026-12-14-store-testdb-helpers-plan.md` (test-suite audit, infra area, D8 unit 7; findings INFRA-5, INFRA-7, INFRA-8)

## What was built

`internal/testutil/must.go` gains six methods on `*TestDB`. Each is moved from a package-local copy and follows the file's existing conventions: `(t, ctx, ...)` first, `t.Helper()`, and a `setup:` prefix on failures.

- `MustIngest(t, ctx, patch, source)`: `merge.Ingest`. A failure names the CVE, the source and the advisory ID.
- `MustCreateOrgMember(t, ctx, orgID, userID, role)`: `CreateOrgMember` for an existing user, membership only. Fixtures that reuse one user can use it, and so can the api login helper, which needs a password user.
- `MustCreateAlertRule(t, ctx, orgID, name)`: a draft `and` rule with one `severity eq critical` condition, the body the store and notify copies share.
- `SetOrgSuspended(t, ctx, orgID, suspended)`: goes through `AdminPatchOrg`, the production path. The raw-SQL copies in notify and alert bypass it (INFRA-7).
- `CountPendingDeliveries(t, ctx, ruleID, channelID)`: counts pending `notification_deliveries` rows for one rule on one channel.
- `ReadEncryptionSentinel(t, ctx)`: reads the sentinel's bytes from `system_settings`.

The copies stay where they are, and their owning sessions adopt the helpers. The store-data session had not answered the signature question when this was built (plan Deviations).

## Tests

New file `internal/testutil/must_test.go`, `package testutil_test`, with one test per helper. Each reads its result back through the store and checks for nil first.

The pending-deliveries test builds this fixture:
1. an alert delivery for rule R on channel C, claimed with `ClaimUntilDeliveriesAttempted`, so it is processing;
2. a pending alert and a pending resolution for R on C, which batch separately;
3. pending deliveries for R on another channel, and for another rule on C.

It expects 2. The sentinel test reads the expected ciphertext independently, because its nonce is random.

## Quality checks

- Baseline: 74 cases (`20261214T102336Z-infra-u7-before.jsonl`).
- Red: BUILD_FAIL, only on the six missing helpers (`20261214T102441Z-infra-u7-red.jsonl`).
- Green: 7 cases, the six tests and `TestGoldenPatch_NVDInParallelTest` (`20261214T102521Z-infra-u7-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`. The break tests follow this commit.
