# Delivery slot and Slack budget: review follow-ups

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fixes from the review of the org slot release, the Slack attempt budget and the URL masking)

## What was built

| Change | Where |
|---|---|
| `NOTIFY_MAX_CONCURRENT_PER_ORG` below 1 is refused. With 0 the claim loop returned every claimed delivery to pending for ever while `Healthy()` stayed true; a negative value panicked in `make`. `config.Load` returns an error naming the setting; `NewWorker` panics with a message naming `MaxConcurrentPerOrg` (a caller that skipped `config.Load`). | `internal/config/config.go`, `internal/notify/worker.go` |
| The delivery goroutine frees its org slot before `wg.Done`, so when `RunOnce` or `WaitForDeliveries` returns, the slots of the deliveries it waited for are free. | `internal/notify/worker.go` `runClaim` |
| PLAN.md §11.2 per-org bullet: the claim is `ORDER BY send_after LIMIT batch` with no per-org limit, so an org with a large due backlog delays other orgs' deliveries by about backlog ÷ batch size ticks; it no longer stalls the claim loop. The startup refusal of a cap below 1 is stated. | `PLAN.md` |
| PLAN.md §11.3 Errors bullet: a URL that does not parse is withheld whole (`[REDACTED]`), not shown by scheme and host. | `PLAN.md` |
| `TestReleaseDelivery_KeepsProgressAttemptsAndError` asserts the 5 s delay, then makes the row due with an `UPDATE` before reclaiming, instead of waiting about 5 s against the 10 s claim deadline. | `internal/store/notification_delivery_test.go` |
| `assertChunks` reads the parsed message numbers (equal to `want` after its check) instead of indexing `want`, which gosec G602 flagged as a false positive once a test passed a single chunk. | `internal/notify/slack_worker_test.go` |

## Tests added

- `TestLoad_RefusesNotifyMaxConcurrentPerOrgBelowOne` (0 and -1 refused, 1 accepted): failed before the check.
- `TestNewWorker_RefusesMaxConcurrentPerOrgBelowOne`: failed before the check. `TestNewWorker_SharesSlackPacer` and `TestDeliver_SlackClaimLostBeforeBegin` now pass `MaxConcurrentPerOrg: 1`.
- `TestWorker_FinishedDeliveryFreesSlotBeforeRunOnceReturns`: one slot per org, one delivery per claim, three consecutive `RunOnce` calls each deliver the org's next delivery and none is released for want of a slot. **It passed 5 of 5 runs before the defer swap:** the window between `wg.Done` and the slot release is nanoseconds, and the next `RunOnce` spends milliseconds on its database claim before it tries the slot. It pins the behaviour but does not reliably catch the old order. A deterministic test would need a hook in production code between the two deferred calls; that was not added.
- `TestWorker_SlackAttemptAlwaysSendsOneChunk`: a pacer clock that moves 31 s at every reading spends the budget before the first check. One chunk is still sent per attempt, and three attempts complete the delivery with `attempt_count` 0. With the `k > alreadySent` guard removed, it failed (`messages sent = [], want [1]`), so the guard stays.
- `TestChannelTest_Webhook_FailureLogsMaskedURL` (internal/api): a channel test to `https://hooks.invalid/services/T0000/B0000/<secret>` logs a warning naming the channel and `https://hooks.invalid/***`, and the log holds neither the secret nor `/services/`. It replaces the default slog handler, so it does not run in parallel. With the URL masking in `Send` disabled, it failed.

## Quality checks

- `go test ./internal/notify/ -count=1`: ok, 171 top-level tests pass; after the `assertChunks` change, `-run TestWorker_Slack` again: ok, 15 tests.
- `go test ./internal/config/ -count=1`: ok, 30 tests.
- `go test ./internal/store/ -count=1 -run Release`: ok (both `TestReleaseDelivery_*`; the first now finishes in about 5 s, of which about 4.5 s is container start).
- `go test ./internal/api/ -count=1 -run ChannelTest`: ok, 9 tests.
- `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/config/... ./internal/store/... ./internal/api/...`: 0 issues.
- `go build ./...`: ok.
