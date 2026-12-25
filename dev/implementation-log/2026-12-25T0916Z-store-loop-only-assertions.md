# 2026-12-25 09:16Z — store tests check the row count before their loops

**Plan:** `dev/plans/2026-12-25-store-loop-only-assertions-plan.md` (the search, the five tests, and the one left alone).

**What was built.** Five tests in `internal/store` that asserted on query results only inside a loop now require the row count first:
- `TestListAlertRules_StatusFilter`: exactly the one active rule, by ID
- `TestRenewDBSCSession_NewerSession` (first subtest): one refresh token
- `TestReadCheckCandidates_CPERowsBelowKeyLimit`: six listed advisories
- `TestListFeedFetchLogsPaginated/fields`: four nvd logs
- `TestReplaceWatchlistItems_SameListChangesNothing`: two live items

Two more tests, found by Astra turn 031, now require a lookup to find its row before the checks that depend on it: `TestRegisterDBSCKey_RefreshToken/another_session's_token` (`browser_session_test.go`) and `TestReplaceWatchlistItems_ReaddedItemIsNewRow` (`watchlist_replace_test.go`).

**Why.** The pattern of finding SD-11 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`): an empty result passes such a test.

**Evidence.**
- Case set: the seven tests (26 cases), `diff-cases` SAME, passing under `-race -count 3`.
- Seven breaks, each emptying the result one test reads: every new version fails, and every old version passes, which proves each gap. For the nvd logs this holds for the `fields` subtest run alone. Its sibling `feed_filter` already requires all four IDs from the same query, so the whole test did catch that break.
- One more break, the status filter returning every rule: red in both versions.
- `golangci-lint` on `./internal/store/` is clean.

**Also in this PR.** The plan of PR #589 (`dev/plans/2026-12-25-store-remove-local-rule-helpers-plan.md`) records its merge commit, `fec972e8`.
