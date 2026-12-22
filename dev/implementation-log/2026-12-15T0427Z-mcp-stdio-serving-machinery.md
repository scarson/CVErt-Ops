# MCP stdio serving machinery

> **Date:** 2026-12-15
> **Commits:** `563dd9b7`..`98a9cd8f`, and the review fixes `26ec2581`..`3fca7bb2` (2026-12-22), on `feat/mcp-stdio-server`
> **Plan:** `docs/handoffs/2026-12-14-agent-access/stdio-brief.md` part B, the `internal/mcpserver` half (B3 to B5, B7, and B9's `internal/mcpserver` tests); the `cvert mcp` command, its tests and docs follow in a separate pull request. Design: `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` §7.8 (the one-request lane) and §7.9 (`cvert mcp`).

## What was built

| Feature | Files | Description |
|---|---|---|
| One-request lane | `internal/mcpserver/stdiolane.go` | FIFO by entry, cancellation that leaves or passes the lane on, a release that takes effect once; the `Call.BeforeAttempt` of every tool call and identity lookup |
| Identity | `internal/mcpserver/stdioidentity.go` | `LookupIdentity` (whoami through the lane, 5-second deadline, no late answer); `identityFromWhoami` and `*IdentityError` for the usable-identity rules |
| Server and gate | `internal/mcpserver/stdio.go` | `NewStdioServer`, `Serve`; serialized lookups, single publication, permanent failed registration state, lifetime-linked requests, JSON-RPC error for a failed `tools/list`, fixed errors per ending with a precedence |
| Frame reader | `internal/mcpserver/stdioframes.go` | one object per line, bounded memory, strict JSON and `jsonrpc.DecodeMessage` before the SDK sees any byte |
| Unanswered calls | `internal/mcpserver/stdiocalls.go` | the calls read from the input whose response is not written; the end of the input reaches the SDK once none is left |
| Output owner | `internal/mcpserver/stdioout.go` | one writer goroutine, outbound key guard, fatal failed and short writes, shutdown that abandons a blocked write |

## Key implementation decisions

- **Clean end of input gets a grace period** (`defaultShutdownGrace`, 2 seconds): the calls already read are answered before the SDK sees EOF, on which it would cancel them and write no response. After the grace, a call still running is cancelled and a response blocked on stdout is abandoned, and the session ends with `ErrOutputUndelivered`. An open `subscriptions/listen` and a call the host cancelled do not hold the session open. Malformed input, cancellation and output failure stop it at once.
- **The input reaches the SDK through a pipe** fed by a goroutine that runs the frame reader, so a malformed frame ends the SDK's reader with a non-EOF error and signals Serve independently of `Server.Run`.
- **Blank and whitespace-only lines are skipped**, as the SDK's own decoder skips whitespace between values.
- **Test-only hooks** `lane.onQueue`, `lane.onLeave` and `StdioServer.onGateWait` let the end-to-end tests wait for a request to be queued or held at the gate without sleeping.

- **The streams' `Close` is waited for only within the shutdown bound**: closing a file can wait for a blocked read or write of it (`internal/poll` on Windows waits for every outstanding operation), and the SDK closes its reader with its connection's lock held.

## Gotchas discovered

- **The SDK stops writing at its reader's EOF**: `jsonrpc2.Connection.write` refuses every message once the read side has ended, so a lost response never reaches the output owner and leaves no trace there.
- **A slow registration announces several list changes**: the SDK debounces by 10 ms from each `AddTool`, so a client handler in a test must not block on a bounded channel.
- **A request cancelled by the client returns on the client before the server has processed `notifications/cancelled`**: a test must wait for the queued attempt to leave the lane before releasing the lane, or the cancelled call can still be admitted.
- **A test that blocks an httptest handler must release it at cleanup**, before `httptest.Server.Close`, which waits for every handler.

## Quality checks

- **go build ./...:** clean
- **golangci-lint run --allow-parallel-runners ./internal/mcpserver/...:** 0 issues
- **Tests:** each new test red then green by name; `internal/mcpserver` whole once at the end: ok. No database test.
