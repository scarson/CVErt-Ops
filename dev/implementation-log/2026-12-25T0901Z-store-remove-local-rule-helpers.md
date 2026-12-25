# 2026-12-25 09:01Z — store tests use only the TestDB rule and suspension helpers

**Plan:** `dev/plans/2026-12-25-store-remove-local-rule-helpers-plan.md`.

**What was built.**
- The last 77 calls of two local helpers in `internal/store`'s tests moved to the `TestDB` methods: 61 `mustCreateAlertRule` and 16 `setOrgSuspended`. By file: `alert_rule_test.go` 56 and 11, `alert_event_suspension_test.go` 4 and 3, `alert_event_fanout_test.go` 1 and 2. Both local helpers are deleted.
- The comment of `TestExecuteDSLQuery_SeverityMatchesStoredCase` (`dsl_executor_test.go`) no longer says GHSA stores lowercase severity, and its row `CVE-2024-GHSA` is now `CVE-2024-CUSTOM`. The GHSA adapter uppercases severity.

**Why.** The last part of finding SD-6 in `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`: helpers duplicated between packages.

**Evidence.**
- Case set: 73 tests (115 cases), `diff-cases` SAME, passing under `-race -count 3`.
- Break in `TestDB.SetOrgSuspended` (it changes nothing): 18 cases fail.
- Break in `TestDB.MustCreateAlertRule` (it changes the name): `TestListAlertRules_RLSIsolation` fails.
- A break that created rules as `active` instead of `draft` failed no test here. Two tests use a draft rule to exercise status filtering, but none checks the rule's starting status. testutil's own test does, with the logic and conditions (`internal/testutil/must_test.go:83`).
- `golangci-lint` on `./internal/store/` is clean.
- Astra turn 030: no blockers or should-fixes. It confirmed that all 16 suspension calls get a background context and that all 77 calls keep the right `t`.

**Found, not fixed.** `TestListAlertRules_StatusFilter` (`internal/store/alert_rule_test.go`) checks the rules returned for `status=active` only inside a loop, so a filter that returns nothing passes. It was there before this unit and is not fixed here.

**Also in this PR.** The plan of PR #585 (`dev/plans/2026-12-25-store-digest-cves-through-merge-plan.md`) records its merge commit, `918e0d32`.
