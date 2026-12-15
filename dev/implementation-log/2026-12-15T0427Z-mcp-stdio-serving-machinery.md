# MCP stdio serving machinery

> **Date:** 2026-12-15
> **Commits:** `563dd9b7`..`98a9cd8f` on `feat/mcp-stdio-server`
> **Plan:** `docs/handoffs/2026-12-14-agent-access/stdio-brief.md` part B, the `internal/mcpserver` half (B3 to B5, B7, and B9's `internal/mcpserver` tests); the `cvert mcp` command, its tests and docs follow in a separate pull request. Design: `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` §7.8 (the one-request lane) and §7.9 (`cvert mcp`).

## What was built

| Feature | Files | Description |
|---|---|---|
| One-request lane | `internal/mcpserver/stdiolane.go` | FIFO by entry, cancellation that leaves or passes the lane on, a release that takes effect once; the `Call.BeforeAttempt` of every tool call and identity lookup |
| Identity | `internal/mcpserver/stdioidentity.go` | `LookupIdentity` (whoami through the lane, 5-second deadline, no late answer); `identityFromWhoami` and `*IdentityError` for the usable-identity rules |
| Server and gate | `internal/mcpserver/stdio.go` | `NewStdioServer`, `Serve`; serialized lookups, single publication, permanent failed registration state, lifetime-linked requests, JSON-RPC error for a failed `tools/list`, fixed errors per ending with a precedence |
| Frame reader | `internal/mcpserver/stdioframes.go` | one object per line, bounded memory, strict JSON and `jsonrpc.DecodeMessage` before the SDK sees any byte |
| Output owner | `internal/mcpserver/stdioout.go` | one writer goroutine, outbound key guard, fatal failed and short writes, shutdown that abandons a blocked write |

## Key implementation decisions

- **Clean end of input gets a grace period** (`defaultShutdownGrace`, 2 seconds): the session may still deliver responses to requests that arrived just before EOF; after the grace, a response blocked on stdout is abandoned and the session ends with `ErrOutputUndelivered`. Malformed input, cancellation and output failure stop it at once.
- **The input reaches the SDK through a pipe** fed by a goroutine that runs the frame reader, so a malformed frame ends the SDK's reader with a non-EOF error and signals Serve independently of `Server.Run`.
- **Blank and whitespace-only lines are skipped**, as the SDK's own decoder skips whitespace between values.
- **Test-only hooks** `lane.onQueue`, `lane.onLeave` and `StdioServer.onGateWait` let the end-to-end tests wait for a request to be queued or held at the gate without sleeping.

## Gotchas discovered

- **A request cancelled by the client returns on the client before the server has processed `notifications/cancelled`**: a test must wait for the queued attempt to leave the lane before releasing the lane, or the cancelled call can still be admitted.
- **A test that blocks an httptest handler must release it at cleanup**, before `httptest.Server.Close`, which waits for every handler.

## Quality checks

- **go build ./...:** clean
- **golangci-lint run --allow-parallel-runners ./internal/mcpserver/...:** 0 issues
- **Tests:** each new test red then green by name; `internal/mcpserver` whole once at the end: ok. No database test.
