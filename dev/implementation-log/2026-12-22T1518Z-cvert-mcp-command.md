# cvert mcp, the MCP tools over stdio

> **Date:** 2026-12-22
> **Commits:** from `6fae5c75` on, on `claude/cvert-mcp-command`
> **Plan:** `docs/handoffs/2026-12-14-agent-access/stdio-brief.md` part B, the command half; the serving machinery is `2026-12-15T0427Z-mcp-stdio-serving-machinery.md` (pull request 526)

## What was built

| Feature | Files | Description |
|---|---|---|
| The command | `cmd/cvert/mcp.go`, `cmd/cvert/main.go` | `cvert mcp`, `--enable-write-tool`, `CVERT_WEB_URL`; the configuration is refused before any request; the exit code and one fixed diagnostic per ending |
| Startup | `classifyStartup` in `cmd/cvert/mcp.go` | the HTTP status of `whoami` decides whether to exit (4, 5, 8 or 1) or to serve with no tools |
| Standard error | `cmd/cvert/mcpstderr.go` | log records and diagnostics through a bounded queue and one writer; a record that holds a supplied secret is withheld |
| Documentation | `docs/client.md`, `docs/agents.md`, `PLAN.md` §16.2, the design's §7.8 and §7.9, `README.md` | setup of a host, the identity snapshot, writes without an answer, exit codes, limits |

## Key implementation decisions

- **Only `cvert mcp` handles signals** (`signal.NotifyContext` in `run`, for SIGINT and SIGTERM). It exits 1 with a fixed diagnostic. Every other command keeps the default action.
- **The process's own end is checked before an undelivered message**, because `Serve` can return either for the same signal. The failure of a stream is named before both.
- **A stderr that nobody reads must not hold a call**, so records are queued (256), then dropped and counted. The exit waits at most one second for the queue. The diagnostic of the session's end is kept apart from the queue and written last, so a full queue does not lose it.
- **Diagnostics repeat no server or network text**: they are fixed text and the HTTP status. `cvert whoami` shows the server's reason.
- **The default web base is checked for the key too**, not only `CVERT_WEB_URL`, since both end up in tool results.
- **`main` discards the standard logger's output, for every command.** Go's HTTP transport logs the first bytes a server sends outside an answer, which can hold the key, straight to stderr.

## Gotchas discovered

- **On Unix a write to a closed stdout ends the process by SIGPIPE** before it can report exit 1: the Go runtime does that for descriptors 1 and 2. An in-memory pipe does not show it; `TestMCPStdioProcess` does, with a child process, and accepts both endings. A closed stderr does the same at the first log record; `docs/client.md` states it.
- **The SDK client cancels a call asynchronously**, so the test of a cancelled queued call writes raw frames and uses the answer to a later request as the proof that the cancellation was read.
- **The SDK lists tools by name**, not in the order of registration.

## Quality checks

- **go build ./...:** clean, after merging `dev` at `738b4fc3`
- **golangci-lint run ./cmd/cvert/... ./internal/mcpserver/...:** 0 issues
- **Tests:** each `TestMCP*` test failed first against a command that served nothing, then passed; the final run was with `-race`. `internal/mcpserver` whole once: ok. `TestCommandsAgainstARealServer/stdio`: one failing run (write tools never offered), one passing.
- **Review:** the leaked server bytes and the lost last diagnostic each had a failing test first. Sixteen deliberate defects in `cmd/cvert` were each run against the narrowest test. Two in the check of stderr for the key passed until `TestMCPStderrWithholdsTheKey` was added; the rest are caught except the removal of the web base's whole-string key check, which the checks of its path and host repeat.
- **Clients that do not use the Go SDK:** the built binary against a stub API with the official TypeScript SDK 1.32.3 and Python SDK 2.4.0: initialize, tool list, one read, a write tool not offered (refused, no request), end of input. The TypeScript run also had a named write that the API refused with 403, and saw exit 0.
- **Not run:** a real agent host, Windows, macOS. `GOOS=windows go vet ./cmd/cvert` is clean.
