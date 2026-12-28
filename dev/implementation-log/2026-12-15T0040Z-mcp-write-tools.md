# MCP write tools: add_watchlist_item and remove_watchlist_item

> **Date:** 2026-12-15
> **Commits:** `67641ae1`..`cb812f5a` on `feat/mcp-write-tools`
> **Brief:** `docs/handoffs/2026-12-14-agent-access/mcp-write-tools-brief.md` (the two MCP write tools, the deployment switch that offers them, and their uncertain-outcome rule)

## What was built

| Feature | Files | Description |
|---|---|---|
| Shared item validation | `internal/apiclient/watchlistitem/`, `internal/apiclient/writes.go`, `client.go`, `cmd/cvert/watchlistitems.go` | Item rules, UUID check and `WriteOutcomeUnknown` moved out of the CLI; validation returns a field and a fixed reason; `Client.ContainsKey` predicate |
| Write tools | `internal/mcpserver/watchlistwrites.go` | Closed schemas, semantic variant and credential checks before dispatch, add and remove projections, typed duplicate as `already_present` |
| Write-aware run | `internal/mcpserver/writerun.go`, `catalog.go`, `tools.go` | `runWrite`: entry refusal by `callEnded`, a per-call pacer recording dispatch, a classifier that reads the error before the call's end; `write_outcome_unknown` with reconciliation advice; a receiving middleware that replaces the SDK's echoing argument errors |
| Configuration | `internal/config/config.go`, `internal/api/server.go`, `mcp.go`, `.env.example`, `docker/compose.prod.yml` | `MCP_WRITE_TOOLS`; catalog built in `NewServer` before goroutines, an invalid name a startup error |
| Transport and strict JSON | `internal/api/mcp_transport.go`, `mcp.go` | POST and DELETE item routes admitted; every `tools/call` held to strict JSON before the SDK |
| Real-server tests | `internal/api/mcp_http_write_test.go` | Write-enabled servers over the corpus database: eligibility, real writes, audit rows, cross-org, strict JSON |

## Key implementation decisions

- **No top-level `oneOf` in the add schema.** Anthropic's tool input schema refuses `oneOf`/`anyOf`/`allOf` at the top level, so the add schema is one closed object with `minProperties`, `dependentRequired` (ecosystem with package_name) and `dependentSchemas` (each variant excludes the others). The handler checks the variant again.
- **Dispatch is the hand-over to the transport**, recorded by a zero-delay `OrgPacer` on a copy of `MCPPolicy()`; a transport refusal after it (the allow-list included) counts as dispatched.
- **An answer received keeps its kind** in an unknown outcome (a 5xx stays `problem`); only a transport failure or a bare context end takes `deadline_exceeded` or `canceled` when the call has ended.
- **`run` is unchanged for reads**; writes use `runWrite` through `addWriteTool`, sharing `callContext` and `logCall`.

## Gotchas discovered

- `store.ListAuditEntries` filters by `after` and `before`: a zero `Before` returns nothing.
- The Write tool decodes `_` in its input; the escaped-name JSON case was restored with `chr(92)`.
- `bodyclose` flags a func value returning `*http.Response`; test transports are typed `http.RoundTripper`.

## Quality checks

- **golangci-lint** (mcpserver, api, apiclient, config, cmd/cvert): 0 issues.
- **Tests:** `internal/apiclient` and `watchlistitem` whole once; `internal/mcpserver` whole once; named CLI, transport, config, protocol, compose, guide and spec guards; `TestMCPHTTP` red (mutated) then green. `openapi.json` and `go.mod` unchanged.
