# cvert client and cvert mcp follow-ups

> **Date:** 2026-12-22
> **Commits:** on `claude/mcp-command-follow-ups`, from `bde01816`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| A closed stderr or stdout | `cmd/cvert/main.go` | `cvert mcp` ignores SIGPIPE. A stderr the host closed only loses the log records; a closed stdout ends the process with exit 1 |
| TLS certificate errors | `cmd/cvert/report.go`, `cmd/cvert/mcp.go` | `certificateFault` names the cause in fixed text. `cvert mcp`'s startup line has it and points to `cvert whoami`; every other command prints it as a `cause:` line under the error |
| Empty IDs | `cmd/cvert/cves.go` | `cves get`, `cves sources` and `cves fix-status` refuse an empty ID with exit 2 |
| Byte order mark | `cmd/cvert/checkinput.go`, `cmd/cvert/watchlistitems.go` | `watchlists items replace --cves` skips one at the start, as `check`'s purl input does |
| Watchlist texts | `docs/agents.md`, `docs/client.md`, `internal/mcpserver/watchlistwrites.go`, `web/src/components/watchlist/AddItemDialog.vue` | Which distributions' advisories name source packages; a CPE item is a literal prefix, not a pattern (not in the dialog) |

## Key implementation decisions

- **SIGPIPE is ignored for `mcp` only.** The other commands write once, at their end, and a reader such as `head` expects them to end by the signal.
- **It stays ignored until the process exits,** because a diagnostic can still wait for its write when the session has ended.
- **A certificate failure stays an outage:** the process serves no tools and asks again, because the server's certificate can be renewed while it runs.
- **`cvert mcp` shows fixed text only.** The names in the certificate and the server's address are in `cvert whoami`'s error.
- **JSON input still refuses a byte order mark.** JSON text must not start with one (RFC 8259, section 8.1), the server refuses it too, and rule input is sent byte for byte.
- **The key file still refuses one,** as `docs/client.md` documents.
- **Tests hold the source package rule to the code:** the agent guide and the MCP description must name the distributions of `ecosystem.NamesSourcePackages`, and no other.

## Gotchas discovered

- **The migrate CLI needs `x-multi-statement=true`.** With v4.20.1 on PostgreSQL 18, `up` with a plain URL stops at migration 1 and leaves it dirty, and `down 1` with a plain URL stops at migration 74. With the parameter all 76 migrations apply and roll back. The role `cvert_ops_app` must exist first; the Compose install creates it.

## Quality checks

- **go build ./..., go vet and golangci-lint (`cmd/cvert`, `internal/mcpserver`, `internal/api`):** clean
- **Tests:** all of `cmd/cvert` and `internal/mcpserver`, and the agent guide tests of `internal/api`, pass; the dialog's Vitest file passes, and the web lint and type check are clean. The full suites run in CI on the pull request.
