# Store tests: checked setup errors and clock-independent timestamps

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, unit U-store-1 as the orchestrator scoped it: SD-4 in the files no other work holds, SD-5, SD-7. Plan: `dev/plans/2026-12-14-store-setup-errors-clock-plan.md`. Commits `fa86e572`, `1db5ae98` and `28571660` on branch `claude/store-setup-errors-clock`.

## What was built

| Change | Files | Description |
|---|---|---|
| Checked setup errors (SD-4) | `group_test.go`, `jobs_test.go`, `org_tier_test.go` | The six discarded setup errors are checked. The two job tests also check that `ClaimJob` returned the enqueued job, and enqueue with a `run_after` an hour in the past so the claim does not depend on the clock. |
| Clock-independent timestamps (SD-5) | `scim_config_test.go`, `cve_fix_first_seen_test.go` | The 10 ms sleeps are gone. SQL moves the baseline rows' timestamps an hour into the past (checking the rows affected), and the ordering assertions stay. The SCIM tests now assert that the update moved `updated_at` past the baseline's. Because a backdated baseline lets an ordering check pass for a timestamp written from an old value, `requireRecent` (`scim_config_test.go`) also checks that the new value is within ten minutes of the database's clock, before or after (`28571660` made the window two-sided, from review round 2), and the fix test backdates the CVE's `date_first_seen` by two hours so a fix date copied from it is not recent (`1db5ae98`, from the Astra PR review). |
| Row labels | `cve_fix_first_seen_test.go` | The unchanged-rows check labelled its third row with the wrong key (the new `Debian:13` fix instead of `Ubuntu:24.04:LTS`). Each row is now labelled by its own index; the rows and comparisons are the same. |
| Parallel (SD-7) | `timeout_test.go` | `TestSetStatementTimeout_CancelsSlowQuery` calls `t.Parallel()`. |

No production code changed. Not in this unit, because other work holds the files: the SD-4 sites in `alert_rule_test.go` and `watchlist_test.go`, `TestUpdateAlertRuleRun_WithError` (SD-11) and `strPtr` (SD-6).

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, eight named tests.

- Case set: `diff-cases` SAME (8 cases), before `20261214T092859Z-store-u1-before`, after `20261214T093709Z-store-u1-after-2`.
- Timing: 7.40 s before, 7.50 s after (package elapsed). SD-7 was estimated at about 0.1 s, below the run-to-run spread.
- Loop rows without `t.Run` in `TestInsertCVEFixFirstSeen_RecordsEachFixOnce`, same before and after: the validity loop over the three first-insert rows, and the unchanged-rows check over rows 0, 1 and 3 of the second insert.
- Break tests, each restored with `git checkout --`:
  - `ClaimJob` query given `AND false` (`internal/store/generated/jobs.sql.go:28`): `jobs_test.go:548` and `:581`, "ClaimJob = <nil>, want the enqueued job". Before this change `TestHasPendingOrRunningJob_Succeeded` passed under this break (Astra plan review).
  - `UpdateSCIMConfig` without `updated_at = now()` (`scim_config.sql.go:147`): `scim_config_test.go:160`, "updated_at ..., want after ...".
  - `InsertCVEFixFirstSeen` with `SELECT DISTINCT` and `DO UPDATE SET first_seen_at = now()` (`cves.sql.go:683,690`): `cve_fix_first_seen_test.go:123`, one error per unchanged row.
  - `UpdateSCIMConfig` writing `updated_at = now() - interval '30 minutes'`: "updated_at = ..., want within the last ten minutes".
  - `InsertCVEFixFirstSeen` writing `first_seen_at = now() - interval '30 minutes'`: "first insert first_seen_at = ..., want within the last ten minutes".
  - `InsertCVEFixFirstSeen` writing the CVE's `date_first_seen`: `cve_fix_first_seen_test.go:92`, "first insert first_seen_at = ..., want within the last ten minutes".
- `--race --count 3`: PASS at `fa86e572` (`20261214T093723Z-store-u1-race3`), with the recency check applied but not yet committed (`20261214T094423Z-store-u1-race3-2`, HEAD `15b3542b`), and at `28571660` (`20261214T094653Z-store-u1-race3-final`). Case set at `28571660`: SAME.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
- Astra PR review: turn 10 found the recency gap above (applied in `1db5ae98`); turn 11 found the check one-sided (applied in `28571660`) and two record corrections (applied). Three rounds were not needed.
- Astra plan review (turn 9): two corrections (the past `run_after`; `SELECT DISTINCT` in the third break test) and the corrected prediction for the `ClaimJob` break, applied.

## Gotchas

- `ClaimJob` reports "no job due" as `nil, nil`, and `CompleteJob` and `FailJob` are `:exec` queries that succeed on zero rows. A test that only checks their errors does not notice a failed claim; check the returned job.
- A mutation that turns `ON CONFLICT DO NOTHING` into `DO UPDATE` fails with a cardinality error when one insert carries the same key twice; add `DISTINCT` for the mutation.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
