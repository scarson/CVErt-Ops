# Chunked, paced and resumable Slack delivery

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (chunked, paced, resumable Slack delivery)

## What was built

| Change | Files | Description |
|---|---|---|
| Format branch | `internal/notify/worker.go` | `deliverWebhook` reads the channel config first and sends a `slack`-format channel through `deliverSlack`. The `json` path builds and sends the same body as before and ignores chunk progress. |
| Slack delivery | `internal/notify/slack_delivery.go` | `deliverSlack` resolves the title (rule name through `ruleIdentity`, or report name through `reportName` for a digest), renders with `slackMessages` (a render error is a `permanentDeliveryError`), calls `BeginChunkedDelivery` with `chunkDestination(cfg)`, and sends each remaining message: wait on the pacer for `cfg.URL`, `Send`, then `RecordChunkSent` in its own transaction. A failed send or progress write returns a `*chunkError` (`chunk k of n: ...`). A fenced write that reports `owned = false` returns `errClaimLost`. When the recorded progress already covers every message, nothing is sent and the delivery completes. |
| Destination identity | `internal/notify/slack_delivery.go` | `chunkDestination(cfg)` is the lowercase hex SHA-256 of `format + "\n" + URL`, stored as `chunks_destination`. Progress resumes only at the same format and URL. |
| Lost claim | `internal/notify/worker.go` | `deliver` logs `errClaimLost` through `logClaimLost` (result `sending stopped`) and returns with no terminal write and no metrics. |
| Org-visible chunk errors | `internal/notify/webhook.go` | `ErrorForOrg` returns a receiver answer or config error as before. Any other cause inside a `*chunkError` becomes `chunk k of n: ` plus `ErrCauseWithheld`, which still matches `errors.Is(..., ErrCauseWithheld)`. |
| Shared report name | `internal/notify/worker.go` | `reportName` holds the report-name lookup `deliverEmail` had inline; email and Slack digests both use it. |
| Test seams | `internal/notify/worker.go`, `internal/notify/export_test.go` | `Worker.pacer` defaults to the process-wide `slackPacer`; `Worker.recordChunkSent` defaults to `store.RecordChunkSent`. `export_test.go` gives `notify_test` `UseSlackPacer`, `FailChunkProgressOnce` and `ChunkDestination`. |
| Tests | `internal/notify/slack_worker_test.go`, `internal/notify/chunk_error_test.go` | See quality checks. |

## Key implementation decisions

- **The config is parsed before the body is built** in `deliverWebhook`, because the format decides the body. For the `json` format the result is the same: `webhookBody` cannot fail on a payload read from a jsonb column, and both errors are permanent.
- **`record progress:` wraps the store's error,** so a progress write failure reads `chunk 2 of 3: record progress: record chunk sent: <cause>`. The cause is withheld from org members; the chunk is not.
- **A lost claim records no metrics.** The worker that owns the claim records the delivery's result and metrics.
- **The pacing test reads slots, not request times.** Its clock always reads one instant and its waits return at once, so the test checks the slots the pacer granted: the other URL's only slot is that instant, and the shared URL's six slots are each at least one second apart.

## Gotchas

- **A retried row keeps `last_attempted_at`,** so `runClaimUntilAttempted` (which waits for rows never attempted) does not wait for a retry. The tests make a retry due with `send_after = now() - interval '1 minute'` and run one claim tick; the past time keeps the claim's `now()` after it whatever the database clock does.
- **The stale-claim test reclaims the row from inside the receiver's handler,** while the first chunk is in flight. The handler and the test share `id` and the second claim under a mutex, since a request over loopback TCP is not an ordering the race detector sees.

## Quality checks

- **Tests first:** with the Slack branch not yet wired, the Slack worker tests failed because the channel got one json request (`request 1 has no message number: [{"cve_id": ...`), and `TestErrorForOrg_ChunkError` failed with the chunk missing from the withheld text. All pass after.
- **Break checks:** a pacer made per delivery fails `TestWorker_SlackPacesMessagesPerDestination` (shared-URL slots 0s apart); ignoring `owned = false` from the progress write fails `TestWorker_SlackStaleClaimStopsWithoutResult` (3 requests, want 1); a retryable render error fails `TestWorker_SlackRenderErrorFailsPermanently` (status pending). Each break was reverted.
- Tests added: `TestWorker_SlackSendsChunksInOrder` (45 CVEs, three requests in order, each with its own CVEs, rule-name header, signature header), `TestWorker_SlackChunkFailureResumesAtFailedChunk` (500 on request 2: pending, `chunks_sent = 1`, error `chunk 2 of 3: webhook POST: unexpected status 500` for admins and org; retry sends chunks 2 and 3, chunk 2 byte-identical), `TestWorker_SlackDestinationChangedSendsAllChunks`, `TestWorker_SlackReplaySendsAllChunks`, `TestWorker_SlackStaleClaimStopsWithoutResult` (one request, row still `processing` under the second claim, `chunks_sent = 0`, no error written), `TestWorker_SlackProgressWriteFailureResendsChunk` (chunk 2 sent twice in all; org error `chunk 2 of 3: ` plus the withheld text), `TestWorker_SlackRateLimitedChunkRetriesAfter` (backoff 300s from `Retry-After`), `TestWorker_SlackPacesMessagesPerDestination`, `TestWorker_SlackAllChunksAlreadySentCompletes`, `TestWorker_SlackFormatChangedToJSONSendsOneRequest`, `TestWorker_SlackRenderErrorFailsPermanently`, `TestWorker_SlackTitles` (resolution and digest headings), `TestErrorForOrg_ChunkError`, `TestChunkError_UnwrapsCause`, `TestChunkDestination`.
- `go test ./internal/notify/ -count=1 -run 'Slack|Pacer|Worker|Send|RetryAfter'`: pass (91 top-level tests).
- `go test ./internal/notify/ -count=1`: pass (154 top-level tests).
- `go test ./internal/store/ -count=1 -run 'Deliver|Chunk'`: pass (55 top-level tests).
- `go build ./...` and `go vet ./internal/notify/ ./internal/api/`: clean.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
