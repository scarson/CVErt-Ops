# MCP shared execution for a stdio transport

> **Date:** 2026-12-15
> **Commits:** `e987e946` on `feat/mcp-shared-execution`
> **Plan:** `docs/handoffs/2026-12-14-agent-access/stdio-brief.md` (part A: the shared machinery in `internal/mcpserver` that `cvert mcp` builds on); design `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` §7.8 (one-request lane, deadlines) and §7.9 (`cvert mcp`)

## What was built

| Feature | Files | Description |
|---|---|---|
| Registration apart from the guard | `internal/mcpserver/catalog.go` | `registerTools` adds the offered tools and no middleware; `Register` (the HTTP path) calls it and adds `writeInputGuard` in `guardSchemaErrors` mode, as before |
| Pre-schema key check | `internal/mcpserver/catalog.go` | `guardKeyInArguments` mode refuses, before the SDK's schema step, a call of an offered tool any of whose decoded arguments holds the key; a tool name holding the key gets a fixed JSON-RPC error |
| Attempt hook per call | `internal/mcpserver/catalog.go`, `writerun.go` | `Call.BeforeAttempt` goes into the per-call policy of `run` and `runWrite`; `runWrite` keeps `dispatchRecorder` as `OrgPacer` |
| Local correlation ID | `internal/mcpserver/catalog.go` | `withCorrelationID` puts an ID in the call's context; `logCall` writes it as `correlation_id` when present |
| Write-aware panic recovery | `internal/mcpserver/catalog.go`, `writerun.go` | `run` and `runWrite` recover a panic with a fixed result; a write that handed a request to the transport is `write_outcome_unknown`, one that did not is a definitive internal failure |

## Key implementation decisions

- **The guard mode is a parameter, not a field of `Call`** — `writeInputGuard(call, mode)`; the HTTP path passes `guardSchemaErrors` explicitly, so the opt-in is visible at each call site.
- **The pre-schema check covers offered tools only** — a call of an unknown or unoffered tool passes to the SDK, which answers it without running a handler and repeats only the name; the name itself is checked for the key first.
- **The correlation ID is its own log field** — `correlation_id`, beside the unchanged `request_id` (the HTTP request ID), so it is never confused with a REST response's request ID.
- **Panic results never carry the panic value** — fixed messages; the log line names outcome `internal` and nothing else of the panic.

## Gotchas discovered

- **The SDK does not recover handler panics** — a panic in a tool handler ends the process, so recovery has to be inside `run` and `runWrite`. On the HTTP path this turns a crash into a fixed error result.
- **On the HTTP path a read tool's schema refusal repeats the rejected value** — the SDK's text, kept by `guardSchemaErrors` for read tools other than the three rule tools, quotes a key pasted into, for example, `list_watchlist_items`' `watchlist_id`. The stdio mode refuses such a call before the schema step.

## Quality checks

- **go build ./...:** clean
- **golangci-lint run --allow-parallel-runners ./internal/mcpserver/...:** 0 issues
- **Tests:** the five new tests red (behavioural failures), then green; `internal/mcpserver` whole once: ok. No database test needed.
