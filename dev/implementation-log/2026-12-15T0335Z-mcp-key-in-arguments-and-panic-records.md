# MCP key-in-arguments refusal on HTTP, and panic records

> **Date:** 2026-12-15
> **Commits:** `744989ce`..`cd8a91a4` on `fix/mcp-http-key-in-arguments`
> **Plan:** follows the shared MCP execution entry (`2026-12-15T0315Z-mcp-shared-execution-for-stdio.md`), before `cvert mcp` (`docs/handoffs/2026-12-14-agent-access/stdio-brief.md`, part B)

## What was built

| Feature | Files | Description |
|---|---|---|
| Key check on every transport | `internal/mcpserver/catalog.go` | `writeInputGuard` always refuses, before the SDK's schema step, a call whose arguments hold the caller's key; the guard has no modes. `Register`'s signature is unchanged |
| Panic records | `internal/mcpserver/catalog.go`, `writerun.go` | a recovered tool panic writes one ERROR record (`mcp tool call panicked`) with the tool, request ID, correlation ID, `panic_type` and `stack`, never the value |
| Agent docs | `docs/agents.md` | one sentence: a call whose arguments hold the key is refused without echoing it |

## Key implementation decisions

- **One guard instead of two modes** — the HTTP endpoint needed the pre-schema key check as much as stdio, so the mode parameter was removed rather than kept with one caller.
- **The write tools' field-level key checks stay** — they are now reached only by direct calls, and are tested that way (`addRequest`).
- **The stack holds no argument values** — it is built from `runtime.Callers` and `runtime.CallersFrames`: function, file and line per frame. `debug.Stack()` is not safe here: the runtime traceback prints each frame's argument words (`runtime.printArgs`), aggregate elements and possibly dead slots included, so a fixed-size array passed by value, such as a SHA-256 digest of the key (`internal/auth/apikey.go`), would show its bytes. A test's stack showed leading bytes of an org UUID that way.

## Gotchas discovered

- **Before this change, a key in a schema-valid read argument was sent to the API** — `search_advisories` with the key in `query` sent `GET /api/v1/cves` with it.
- **Go 1.27 names a function literal's frame `panicking.1`**, not `panicking.func1`; the stack assertion matches the prefix.

## Quality checks

- **go build ./...:** clean
- **golangci-lint run --allow-parallel-runners ./internal/mcpserver/...:** 0 issues
- **Tests:** `TestRegisterRefusesKeyInArguments` red then green; `TestToolPanics` red then green; `internal/mcpserver` whole once (only `TestWatchlistWriteTools` failed, on the intended change); `TestWatchlistWriteTools` green by name after its update.
