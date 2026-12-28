# Alert fan-out: concurrency review of the write path, the claim and recovery

> **Date:** 2026-12-22
> **Branch:** `claude/alert-fanout-impl-7f13e9` (scarson/CVErt-Ops#540)
> **Design:** `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`

## What was built

| Change | Files | Description |
|---|---|---|
| Test of a fan-out that waits on the delivery worker's claim | `internal/store/alert_event_fanout_test.go` | `TestFanOutAlertEvent_WorkerClaimsBatchDuringFanOut`: the entry goes to another batch on the claimed channel and to the open batch on the other |
| Lock text corrected | the design, decision 1 | `alert_events` and `notification_deliveries` have no foreign key to `organizations`. Their foreign keys lock the rule row and the channel row |
| Wording | `CLAUDE.md`, `AGENTS.md`, comments in `internal/store` | The rule against splitting names the recording upsert. The `RecordAlertEvent` comment says what follows a failed fan-out |

No production statement changed.

## How the interleavings were checked

Two throwaway tests, not committed, ran against PostgreSQL 18:

- **Every ordered pair.** One operation was held at its commit by a deferred trigger, with all its locks, while the other ran. The first was then committed or cancelled in the server. The operations were the three event writers, resolve, both forms of the claim, suspend, unsuspend, retention, a CVE rename, a rule disable, an unbind, a channel delete, and the worker's claim, over eleven starting states. Each end state was compared with the two serial orders, or with the second operation alone after a cancel.
- **Random load.** Evaluators, resolvers, two recovery loops, page writers, suspensions, retention, two delivery workers and CVE changes ran at once, with fan-outs skipped or cancelled at random. Triggers logged every payload change, and each fire was accounted for at the end.

## Gotchas

- The pairs that matched no serial order all had retention or the worker's claim as one side. Both skip locked rows, so they leave a row for their next run.
- A trigger that reads `cves` sees a later snapshot than the statement that fired it. An audit of supersession must allow for a CVE change between the two, or it reports a false loss.

## Quality checks

- `TestFanOutAlertEvent_WorkerClaimsBatchDuringFanOut` passed three times. It failed when the worker's claim was changed to leave the batch open.
- The whole suites run in CI on the pull request's head.
