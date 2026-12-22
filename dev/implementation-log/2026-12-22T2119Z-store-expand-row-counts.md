# 2026-12-22 21:19Z — expand tests check the event count before their row loops

**Plan:** `dev/plans/2026-12-22-store-expand-row-counts-plan.md`.

**What was built.**
- `TestListAlertEvents_NoExpandLeavesContextNil` and `TestListAlertEvents_ExpandRuleDeletedRule` (`internal/store/alert_event_expand_test.go`) now require the fixture's four events before looping over the rows. The first test does this after each of its two calls. The loops and their assertions are unchanged.

**Why.**
- Finding SD-11 (`dev/test-suite-audits/2026-12-14/inventory-internal-store.md`): both tests asserted only inside a loop over the returned rows, so a `ListAlertEvents` that returned no rows passed them. The file was held until the fan-out work merged (PR #540), so U-store-5 had left this part out.

**Evidence.**
- Case set: the file's four tests before and after, `diff-cases` SAME. All pass under `-race -count 3`.
- Break: `Store.ListAlertEvents` returns no rows when exactly one expansion is requested. Both changed tests fail. The old versions of the same two tests pass against the same break, which confirms the finding. Both files were restored with `git checkout --`.
- Second break, which the orchestrator asked for: the fixture records three events instead of four. Both changed tests fail on their count check: `ExpandCVE only: got 3 events, want 4` and `got 3 events, want the fixture's 4 after the rule's deletion`. The file was restored with `git checkout --`.
- `golangci-lint` on `./internal/store/` is clean.
- Astra turn 026 found no problem with the change and confirmed four is right for every call. Its one wording nit on the plan is applied.

**Also in this PR.**
- The plan of PR #479 (`dev/plans/2026-12-14-feed-ua-transport-clone-request-plan.md`) records its merge commit, `77af5ee0`.
