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
| Checked before it is cached | `internal/api/ai.go` (`compileQueryAnswer`, `invalidAnswerError`) | A generated query that fails validation gets 502, stays charged and is not cached. A cached query is checked in the same way, and one that fails is a miss. |
| Prompt version per feature | `internal/ai/schema.go` (`QueryPromptVersion`, `SummaryPromptVersion`) | Each cached answer and log row carries the version of its own prompt. |
| Thinking tokens | `internal/ai/gemini.go` (`tokenCounts`) | Counted as output. |
| Affected packages in summaries | `internal/api/ai.go` (`summaryPackages`), `internal/store/queries/cves.sql` (`GetCVEAffectedPackageNames`) | At most 20 packages of at most 200 bytes, cleaned like the description, with the number left out. |
| Logs without content | `internal/ai/gemini.go` (`callFailure`), `internal/api/ai.go` | Vendor messages, response bodies, generated queries and validator messages stay out of errors and logs. |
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
- **A package name that is too long is left out, not cut**: a cut name is the name of another package.
  It counts in `affected_packages_omitted`, which the prompt explains to the model.
- **The packages are read before the quota**, so that a database error cannot be logged and refunded
  as a failed LLM call. The material hash in the cache key covers them.

## Gotchas discovered

- `INSERT … ON CONFLICT DO UPDATE … WHERE count < limit` does not guard the first request of a day: the
  insert has no conflict. The `SELECT … WHERE limit <> 0` source does.
- `CURRENT_DATE` follows the session's time zone, while `Retry-After` counts to midnight UTC. The query
  uses `(now() AT TIME ZONE 'UTC')::date`.
- To give a test database another time zone, use `ALTER DATABASE … SET timezone` and then `Pool().Reset()`:
  open connections keep theirs.
- `genai.APIError` prints the API's message and details, and the SDK's error for a response that it
  cannot parse holds the whole body.
- The API's `totalTokenCount` is the sum of the prompt, candidates, tool-use and thoughts counts, so
  `candidatesTokenCount` leaves the thinking out. `promptTokenCount` already holds the cached tokens.

## Quality checks

- `go build ./...`, `go vet` and `golangci-lint` on the changed packages: clean.
- `go test ./internal/ai ./cmd/cvert-ops` and the AI tests of `internal/store` and `internal/api`: pass.
- The whole `internal/api` and `internal/store` packages run in CI.
