# MCP event and watchlist reads

> **Date:** 2026-12-14
> **Commits:** `c6f475b5`..`055ee4df` on `feat/mcp-feed-and-watchlist-tools`
> **Brief:** `docs/handoffs/2026-12-14-agent-access/mcp-feed-tools-brief.md` (the slice "MCP events and watchlist reads" of `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`)

## What was built

| Feature | Files | Description |
|---|---|---|
| Shape rules for three lists | `internal/apiclient/lists.go`, `operations.go` | `ListAlertEvents`, `ListWatchlists` and `ListWatchlistItems` refuse a page that lacks a required member (from `openapi.json`, held in step by `TestObjectRulesMatchOpenAPI`), with no per-entry salvage. Two checks after decoding: a feed page that must carry a position (ascending with entries, or answering a non-empty `after`) has a non-empty `next_cursor`; an item of a known type has its type's fields. |
| `list_alert_events` | `internal/mcpserver/events.go` | The feed in ascending order with `expand=cve,rule`; smaller pages from the same position; `caught_up` judged against `limit_used`; nulls for missing expansions; matched items cut from the end at one event. |
| `list_watchlists`, `list_watchlist_items` | `internal/mcpserver/watchlists.go` | Paged as `search_advisories` is, with cleaned names, links, and an item's `value` built by an explicit switch on its type. |
| Endpoint logger | `internal/api/server.go`, `mcp.go` | `ServerDeps.MCPLogger`, default `slog.Default()`, for the two identity errors and the tools' access-log lines. |
| Transport reach | `internal/api/mcp_transport.go` | Three more allow-list rows, own org only. |
| Search follow-ups | `internal/mcpserver/search.go`, `advisory.go` | `get_advisory` is advised only for an ID its schema admits, through the schema's own pattern and bounds. |

## Key implementation decisions

- **`caught_up` is the tool's own answer** — the feed signals "caught up" by a page shorter than its limit, but a page the tool shrank to fit its budget is short without being the end. `caught_up` compares the entries shown with the limit of the request that produced them.
- **An unusable feed position is an error, not a page** — a server `next_cursor` longer than the 2,048 characters `after` accepts gives kind `cursor_unusable` with no page, since a page that cannot be continued from would be read again without end. The watchlist tools follow `search.go` instead (`continuation_unavailable`).
- **Bisection for the matched-item cut** — an event's matched items are unbounded; the kept count is found by bisection on the encoded length rather than one item at a time.
- **No `rule_name_truncated` flag** — rule and watchlist names are at most 255 characters in the database, under `cleanName`'s 256-character cut, so the cut never applies.
- **`unsupported_values` on the events and items results** — counts every value of the server's answer the client does not know, also one inside a matched item the tool cut.

## Gotchas discovered

- **The Write tool decodes `‮`** — a test string meant to hold the escape held the raw bidi character, which gosec (G116) and staticcheck (ST1018) flagged. Rewritten with a Python script that builds the backslash with `chr(92)`.
- **A fake feed with no events marshals `items` as null** — the wrapper now refuses that, as it should; the test fake sends an empty list.

## Quality checks

- **go build ./...:** pass
- **golangci-lint** (`./internal/mcpserver/... ./internal/api/... ./internal/apiclient/...`): 0 issues
- **Tests:** `internal/apiclient` and `internal/mcpserver` whole, once each, pass. `TestMCPHTTP` (database): red, then green. Database-free in `internal/api`: `TestMCPTransport`, `TestMCPProtocol` and the five spec and inventory guards pass. `openapi.json`, the generated client and `go.mod` unchanged.
