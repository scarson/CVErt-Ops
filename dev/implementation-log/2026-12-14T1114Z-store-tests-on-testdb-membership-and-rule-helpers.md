# Store tests on the TestDB membership and alert-rule helpers

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, the store part of U-store-3 (SD-3, and the `mustCreateAlertRule` part of SD-6). Plan: `dev/plans/2026-12-14-store-tests-on-testdb-helpers-plan.md`. Commit `a1102582` on branch `claude/store-testdb-helpers`.

## What was built

- 100 setup calls of `CreateOrgMember` in ten unheld store test files use `TestDB.MustCreateOrgMember` (PR #413): 35 whose error was discarded and 65 that checked it by hand. `TestCreateOrgMember_Duplicate` keeps its own two calls, because it tests the `ON CONFLICT DO NOTHING` behaviour.
- The 17 unheld calls of the local `mustCreateAlertRule` use `TestDB.MustCreateAlertRule`, which creates the same rule. The local helper, `setOrgSuspended` and `countPendingDeliveries` stay in files the fan-out work holds.

No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, the 224 tests of the 13 changed files by name.

- Case set: `diff-cases` SAME (254 cases), before from a detached worktree at `origin/dev` (`20261214T111238Z-store-u3a-before`), after `20261214T111252Z-store-u3a-after`.
- Break test on both versions: the membership insert names a missing column (`internal/store/generated/org.sql.go:162`). On `origin/dev`, `TestCountAlertRulesByOrg` and `TestGetOrgAPIKey` pass and `TestGetOrgOwnerCount` fails only at `org_test.go:407: GetOrgOwnerCount = 0, want 2`. On the branch all three fail at setup (`apikey_test.go:249`, `org_test.go:398`, `org_tier_test.go:66`: "setup: CreateOrgMember(...): create org member: ERROR: ..."). Restored with `git checkout --`.
- `--race --count 3`: PASS (`20261214T111351Z-store-u3a-race3`).
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
