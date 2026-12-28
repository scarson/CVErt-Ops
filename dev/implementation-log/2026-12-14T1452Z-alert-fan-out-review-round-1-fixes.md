# Alert fan-out review round 1 fixes

> **Date:** 2026-12-14
> **Commits:** `e602f731`, `c84e4eb2`, `298aaa9e`, `ffccf6a0` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md` (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`). These are fixes for the first codex review of the branch that leave the design unchanged. The review's two claim races (a claim that waits on the event row reads the org's suspension from its statement snapshot; an evaluator claim cannot tell a later resolved fire of the same event from its own) await a design decision and are not in this entry, nor is the pre-existing rename deadlock across feed-lock discovery rounds in `internal/merge/pipeline.go`.

## What was built

| Feature | Files | Description |
|---|---|---|
| Recipients of the binding's org | `internal/store/queries/alert_rule_channels.sql`, generated code, `PLAN.md` §11.2 | `ListFanoutRecipients` (alert fan-out), `ListActiveChannelsForFanout` (resolution fan-out) and `ListChannelsForRule` join `notification_channels` with `nc.org_id = arc.org_id` as well as the channel ID. The binding's foreign key names the channel by ID alone, and both fan-out queries run with RLS bypassed, so a binding row naming another org's channel delivered to it |
| EPSS-only recovery test | `internal/notify/recovery_test.go`, `internal/notify/testhelpers_test.go` | `mustCreateAlertRuleWhere` stores the EPSS flags `dsl.Validate` derives from the conditions. `TestRecovery_EPSSOnlyRuleAfterNonEPSSChange` fires through `EvaluateEPSS` with no dispatcher, so the fire's own fan-out is lost |
| Docs | `PLAN.md` §10.4, §11.2, `internal/store/queries/alert_rules.sql` | Supersession stops a later enqueue of a stored payload and does not remove an entry already in a pending batch. The recovery bound is a five-minute grace period; an overlap with a slower fan-out is safe through the atomic claim. `RecordAlertEvent`'s comment: the empty string stands for a null `material_hash`, and a CVE missing from `cves` retires nothing |
| Coverage | `internal/store/alert_event_fanout_test.go`, `internal/notify/recovery_test.go`, `internal/alert/late_binding_test.go` | Evaluator claim against recovery claim on one held event row; supersession during a suspension behind the recovery cursor; a matching control CVE in the candidate-read rename test |

## Key implementation decisions

- **The EPSS-only test runs the evaluator from `internal/notify`.** `internal/alert` does not import `internal/notify`, and the test is in the external `notify_test` package, so no import cycle arises. A nil dispatcher is the evaluator's documented way to lose a fire's fan-out.
- **The flags come from the shared helper.** Computing them in `mustCreateAlertRuleWhere` makes every notify test rule carry the flags a rule saved through the API would; the severity rules keep both flags false.
- **The ListChannelsForRule test uses the superuser store.** Through the application role, RLS on `notification_channels` already hides the other org's channel, so only the superuser store shows the query's own condition.
- **The mixed-mode claim test is a second case of `TestFanOutAlertEvent_ConcurrentClaimsOneWrites`,** not a copy. The waiters' order on the row lock is not controlled, so one mixed case covers both orders.

## Gotchas

- An inconsistent binding can be built only with a raw insert: the bind handler checks the channel's org. `BindChannelToRule` itself would accept it, since the foreign key check ignores RLS.
- `internal/store/queries/report_channels.sql` (`ListChannelsForReport`, `ListActiveChannelsForDigest`) has the same join on the channel ID alone through `report_channels`. It was outside this change and is unchanged.

## Quality checks

- Red before each fix: the three org-isolation tests delivered to, or listed, the other org's channel; the EPSS-only test found no event after `EvaluateEPSS` with the old helper.
- Mutations of the characterization tests, each restored and confirmed with `git diff`: no `FOR UPDATE` in `ClaimAlertEventPayload` fails both concurrent-claim cases; a retirement that keeps the payload fails the supersession traversal test; skipping every match in `recordMatches` fails the rename test's control.
- `go test ./internal/store ./internal/alert ./internal/notify -count=1 -timeout=600s`: all three packages pass.
- `go vet ./...` and `golangci-lint run --allow-parallel-runners`: clean.

## Report channels of the report's org

> **Commit:** `9d176665`

The gotcha above about `report_channels.sql` is fixed here. `ListChannelsForReport` (report channel list API) and `ListActiveChannelsForDigest` (digest runner, RLS bypassed) join `notification_channels` with `nc.org_id = rc.org_id` as well as the channel ID. A grep of `internal/store/queries` found no other join to `notification_channels` on the channel ID alone: the three in `alert_rule_channels.sql` already have the org condition, and the other queries that name the table read it by its own `org_id` or, in `GetNotificationChannelForDelivery`, by a delivery's channel ID with no binding table.

- Tests, each with a raw-insert binding to another org's channel and a same-org control: `TestListChannelsForReport_LeavesOutOtherOrgChannel` (superuser store, since RLS hides the channel on the API path), `TestListActiveChannelsForDigest_LeavesOutOtherOrgChannel`, and `TestWorker_Digest_SkipsOtherOrgChannel` through `RunDigestOnce`.
- Red before the fix: both store calls returned the foreign channel next to the own one; the digest run wrote one delivery to the other org's channel.
- `go test ./internal/store ./internal/notify -count=1 -timeout=600s`: both packages pass (706 and 218 top-level tests). `go vet ./...` and `golangci-lint run --allow-parallel-runners`: clean.
