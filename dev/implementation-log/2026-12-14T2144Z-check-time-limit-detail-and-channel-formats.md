# Check time-limit detail text and channel timestamp formats

## What was built

| Feature | Where |
|---|---|
| The `check_time_limit` problem detail and its problem-type comment say what the agent guide and the declared 503 say: split the items over several requests, not the same request again; a request of one item that still gets it leaves that item unanswered | `internal/api/check.go` |
| `ChannelEntry.created_at` and `updated_at` documented with `format: date-time`, which `ChannelCreateEntry` inherits by embedding | `internal/api/channels.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` |

## Key implementation decisions

- **The generated Go client is unchanged** — it covers only the agent operations, and channels are not among them.

## Quality checks

- **go build ./...:** pass.
- **golangci-lint (`internal/api`):** 0 issues.
- **Tests:** `TestWriteCheckFailure` red then green; `TestOpenAPISpec_ChannelEntryTimestampsAreDateTimes` red then green; the five spec guards in one database-free invocation: pass. No database test.
