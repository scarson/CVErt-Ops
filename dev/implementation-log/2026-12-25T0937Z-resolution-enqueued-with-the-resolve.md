# Resolution enqueued with the resolve

> **Date:** 2026-12-25
> **Commits:** on `claude/resolution-delivery-with-event`, from `686300bb`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Resolve and deliveries in one transaction | `internal/store/alert_rule.go`, `internal/store/notification_delivery.go` | `ResolveAlertEvent` takes a `*ResolutionDelivery` and writes it to the rule's recipients in the transaction that resolves the event. The alert fan-out and the resolve share `enqueueForRecipients` |
| Payload of a resolution | `internal/notify/dispatcher.go` | `Dispatcher.ResolutionDelivery` builds it. A failed read of the CVE is an error; only a CVE with no row gets the payload with its ID and the general reason |
| Evaluator | `internal/alert/evaluator.go` | `resolveMatch` builds the delivery, then resolves. An error in either is a failed resolve, which holds the batch or EPSS cursor |
| Removed | `internal/store/queries/alert_rule_channels.sql` | `ListActiveChannelsForFanout`, which nothing calls: both kinds of delivery use `ListFanoutRecipients` |

## Key implementation decisions

- **Same transaction, no stored payload and no recovery pass.** An alert's fire needs `fanout_payload` because nothing repeats a fire. A failed resolve is repeated by the evaluator while the event is open, so nothing is left to record.
- **Lock order:** org feed lock, org row (shared), event rows, open batch rows in channel-ID order. Two resolves in one org are serialized by the feed lock. Alert and resolution batches are different rows, so a fan-out and a resolve meet only at the org row, which both share, and the event row.
- **The payload is read before the transaction,** as for an alert, so the read does not lengthen the time the org's feed lock is held. Its scores and reason are those of the CVE's row at that moment.
- **A rule deleted, disabled or set to draft before the resolve reads the recipients sends no resolution,** as with an alert. The event still resolves.
- **When the cursor hold runs out,** the event stays open until the CVE is evaluated again. No failure is specific to one channel, so one that lasts 30 batch runs or 3 EPSS runs is a fault of the database, and the run that gives up logs the rule IDs at Error.
- **The org's feed lock is held until the deliveries are written.** Measured on a loaded development machine with one resolve after another into one open batch: a median of 1.6 ms per resolve with no channel, 8 ms with one and 18 ms with five (batch growing to 300 entries). Each append rewrites the batch, so the time grows with it: at 3,000 entries (1.4 MB), with another writer recording fires in the org, 72 ms with one channel and 126 ms with five. Each resolve is its own transaction, so that writer waited for about one resolve at a time. Readers of `alert_events` do not wait.

## Gotchas discovered

- **A test asserted the defect:** `TestResolutionNotification_FanoutErrorLeavesEventResolved` required the event to stay resolved after a failed fan-out. `TestResolutionNotification_FailedDeliveryKeepsEventOpen` replaces it, with a delivery insert that Postgres refuses.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** `internal/store/alert_event_resolution_test.go` forces the interleavings with a second resolve, a lost connection, a suspend, a fan-out, recovery, the delivery worker, retention, and channel and rule edits; `TestIngest_RenameWaitsForResolve` in `internal/merge` covers the CVE rename. `TestListFanoutRecipients_OnlyTheRulesOrg` checks the recipient query's own org conditions, which neither writer can reach with another org's ID. `TestResolutionNotification_LostCommitAnswerSendsOnce` commits a resolve whose caller gets an error. The full suites run in CI on the pull request.
