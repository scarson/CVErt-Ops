# cvert watchlist writes

> **Date:** 2026-12-14
> **Commits:** `72dbc079`..the docs commit on `feat/cli-watchlist-writes`
> **Plan:** brief `docs/handoffs/2026-12-14-agent-access/cli-watchlist-writes-brief.md`; delivery plan section 5, the "CLI events and watchlists" row (its second pull request)

## What was built

| Feature | Files | Description |
|---|---|---|
| Write response validation | `internal/apiclient/writes.go`, `request.go`, `operations.go` | `runExpecting` requires the documented status (201, 204, 200), before a delete's empty answer returns. An added item must be the item asked for; replace counts must be non-negative and `added + unchanged` must equal the distinct items sent, counted as the store counts them. A refused answer is a `*DecodeError`, never resent. |
| Commands | `cmd/cvert/watchlistwrites.go`, `watchlistitems.go` | `watchlists items add`, `remove` and `replace --file`/`--cves`. Every input is validated as the server validates it, before `whoami`. `--file` uses strict `encoding/json/v2` decoding and refuses unpaired surrogate escapes. Uncertain outcomes are named, with snapshot advice for replaces. |
| Base-10 `cves search --limit` | `cmd/cvert/cves.go` | `cves search --limit` now goes through `limitFlag`, as the other list limits do. |

## Key implementation decisions

- **`--file -` is supported through `readInput`**, so a failing reader on stdin tests the read-error rule.
- **The ambiguous-attempt warning uses the invocation's pacer.** A failed replace whose send count grew by more than one warns that an earlier attempt may have committed. The wrapper's error surface is unchanged.

## Gotchas discovered

- **The test fixtures first used CVE IDs such as `CVE-2026-1`.** The server's pattern refuses them (the number needs four digits or more), so refusal cases passed for the wrong reason until the IDs were corrected.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./cmd/cvert/... ./internal/apiclient/...:** 0 issues.
- **Tests:** `TestWatchlistWriteResponses` and `TestWatchlistWrites` red then green; the corrected existing wrapper tests by name; `internal/apiclient` whole once; the `watchlists` real-server subtest once; both boundary tests by name. Full suite not run.
