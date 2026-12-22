# Clients: undecided check items, CNA products, empty filters and full package names

> **Date:** 2026-12-22
> **Commits:** `1cdd608f`.. on `claude/client-undecided-and-names`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` section 4 (rules for client slices)

## What was built

| Feature | Files | Description |
|---|---|---|
| Package names | `internal/mcpserver`, `internal/api`, `docs/agents.md`, `docs/client.md`, `PLAN.md` | `package_name` is the full name as the ecosystem writes it, scope or group included. `namespace` is stored and not used for matching, so callers leave it out |
| CNA products | `cmd/cvert/cves.go` | `cves get --output table` prints a second table of what the CVE Numbering Authority published |
| Undecided items | `cmd/cvert/check.go` | With `check --fail-on`, one note on stderr counts the answered items that are `invalid`, `cannot_evaluate` or `unresolved` |
| Byte order mark | `cmd/cvert/checkinput.go` | One UTF-8 byte order mark at the start of purl input is skipped |
| Empty filters | `cmd/cvert/cves.go` | `cves search` refuses a filter given with an empty value (exit 2, nothing sent) |

## Key implementation decisions

- **The CNA's entries have a table of their own.** A version entry's status can be affected, unaffected or unknown, so its bounds under FIXED and LAST AFFECTED would read as an affected range when it states the opposite. The columns are the CNA's own fields.
- **The exit codes of `check` are unchanged.** Undecided items do not fail the gate. The note is printed whatever the exit code, before the line that explains it.
- **`--severity` is split at commas by the command.** pflag's string slice turns an empty occurrence into no element, so `--severity high --severity "$UNSET"` could not be refused.
- **An empty `--cursor` starts from the first page**, as an empty `--after` does for `events list`: a paging loop starts with an unset cursor.

## Gotchas discovered

- A package item with `package_name` `node` and `namespace` `@types` matches the unrelated package `node`. `TestEcosystemMatch_WatchlistItemNamespaceIsNotCompared` records it.
- The undecided note counts items by status. `no_advisory_found` items and the undecided advisories of an `affected` item also pass the gate without being cleared; `docs/client.md` says so, and the note does not count them.

## Quality checks

- **go build ./...:** clean
- **golangci-lint** (changed packages): 0 issues
- **Tests:** `cmd/cvert`, `internal/apiclient/...` and `internal/mcpserver` pass in full; the spec guards and the agent guide tests of `internal/api` pass, and so does the added `internal/alert` test. The full suite was not run here
