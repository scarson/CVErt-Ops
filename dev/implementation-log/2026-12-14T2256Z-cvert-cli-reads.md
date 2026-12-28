# cvert CLI reads: events list and the watchlist lists

> **Date:** 2026-12-14
> **Commits:** `ab87779c` and the docs commit after it on `feat/cli-reads`
> **Plan:** brief `docs/handoffs/2026-12-14-agent-access/cli-reads-brief.md`; delivery plan section 5, the "CLI events and watchlists" row (its first pull request)

## What was built

| Feature | Files | Description |
|---|---|---|
| `events list` | `cmd/cvert/events.go` | Feed order (`--after`) or `--newest` (`--cursor`), `expand=cve,rule`, every filter checked before `whoami`. A first empty feed poll prints `next_cursor: null`. A refused cursor exits 8 with advice; an oversized success response gets advice by the failed request's own limit. |
| Watchlist reads | `cmd/cvert/watchlists.go` | `watchlists list` and `watchlists items list <id>` with `--cursor`, `--limit` within each route's bounds, `--all` and `--type`. |
| Shared list runner | `cmd/cvert/listing.go`, `pager.go` | One page or `--all` for every list command, `cves search` included. Feed-order `--all` completes on a short page; then the item cap, then a 16 MiB byte bound, stop with `truncated`. |
| Delivery-bound notes | `cmd/cvert/main.go`, `report.go` | A continuation note, or advice naming a cursor read in this command, is replaced by its fallback when stdout is withheld or cannot be written. Table cells are cut to 128 code points after each whole cell is checked for a supplied secret. |

## Key implementation decisions

- **Advice that names a cursor read in this command is a delivery note.** On a withheld or unwritable stdout it becomes "resume from your last committed cursor, or from the beginning if you have none". Advice about the caller's own position (the first page) names "the same --after".
- **An explicitly empty `--cve` is refused**, like the other empty flags, so an unset shell variable cannot drop the filter.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./cmd/cvert/...:** 0 issues.
- **Tests:** `TestEventsList` and `TestWatchlistReads`, red then green; the real-server subtest `events`, red then green (one event entry, expanded, is 491 bytes); the walkAll tests, `TestCvesSearchTableNotesTheCursor` and `TestCLILinksNoServerPackage` by name. Full suite not run.
