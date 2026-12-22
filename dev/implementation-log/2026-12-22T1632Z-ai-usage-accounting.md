# AI usage accounting: failed answers, disconnected clients, refused requests

PLAN.md §13.4 holds the rules. Both AI handlers now take one path, `answerAIRequest`
(`internal/api/ai.go`): cache, quota, LLM call, recording.

## What was built

| Feature | Files | Description |
|---|---|---|
| Unfinished answers are errors | `internal/ai/gemini.go` (`finishedText`) | A blocked prompt, no candidates, or any finish reason but `STOP` fails the call with the API's reason code. The token counts come back beside the error. |
| One request path | `internal/api/ai.go` (`answerAIRequest`, `chargeAIRequest`, `callLLM`, `recordLLMCall`) | An empty answer from any client is a failed call: 503, refund, request log row, no cache entry. An empty cached response is a miss, and the next answer replaces it. |
| Detached recording | `internal/api/ai.go` (`aiBookkeepingContext`) | Charge, refund, log row, token counts and cache write run without the request's cancellation, at most 5 seconds per group. A deferred call records a panic. |
| Atomic charge | `internal/store/queries/ai_usage.sql` (`IncrementAIUsage`) | Checks the limit and counts in one statement, and returns the UTC day it counted on. Refund and token counts take that day. |
| `quota set` limits | `cmd/cvert-ops/quota.go` | Refuses a limit outside 0 to 2147483647 before it connects. |

## Key implementation decisions

- **A cut-off summary is a failure.** The app sets no token limit, so a 2–3 sentence summary that
  reaches the model's own limit has gone wrong, and the response has no field that marks it.
- **Only `STOP` is accepted**, not a list of refused reasons: the SDK gains reasons with each
  release, and one that this code does not know must not pass as an answer. The SDK resolves
  `CONTINUATION` itself before it returns.
- **Tokens of a failed call are counted.** The refund is of the request. The vendor bills the tokens.
- **The recording is synchronous, not `background.go`.** The handler still runs after a disconnect,
  the HTTP server's shutdown waits for it, and `backgroundWork` refuses work while the server closes,
  which would lose the refund.
- **The charge is detached too.** A cancelled commit can succeed on the server and fail in the client,
  and the request would then stay counted with no refund.
- **An unreadable override answers 500.** The tier's limit can be higher than the override.
- **A negative tier limit is unlimited**, as for the limits of PLAN.md §14. Overrides stay 0 or more:
  the table's CHECK constraint refuses less.

## Gotchas discovered

- `INSERT … ON CONFLICT DO UPDATE … WHERE count < limit` does not guard the first request of a day: the
  insert has no conflict. The `SELECT … WHERE limit <> 0` source does.
- `CURRENT_DATE` follows the session's time zone, while `Retry-After` counts to midnight UTC. The query
  uses `(now() AT TIME ZONE 'UTC')::date`.
- To give a test database another time zone, use `ALTER DATABASE … SET timezone` and then `Pool().Reset()`:
  open connections keep theirs.

## Quality checks

- `go build ./...`, `go vet` and `golangci-lint` on the changed packages: clean.
- `go test ./internal/ai ./cmd/cvert-ops` and the AI tests of `internal/store` and `internal/api`: pass.
- The whole `internal/api` and `internal/store` packages run in CI.
