# MCP advisory and component tools

> **Date:** 2026-12-14
> **Commits:** `f1935924`..`3fdb9bd5` on `feat/mcp-data-tools`
> **Plan:** `dev/plans/2026-12-14-mcp-http-read-only-plan.md` (the "Advisory and component tools" pull request)

## What was built

| Feature | Files | Description |
|---|---|---|
| Transport allow-list | `internal/api/mcp_transport.go` | `GET /cves`, `GET /cves/{cve_id}`, `GET /cves/{cve_id}/fix-status` and `POST /orgs/{org_id}/check` admitted, each mapped to its client operation |
| `search_advisories` | `internal/mcpserver/search.go` | Filters mapped to `GET /cves`; a page over the budget is fetched again from the same cursor at half the limit; the shown page's `next_cursor` returned as given |
| `get_advisory` | `internal/mcpserver/advisory.go` | Any advisory ID; description cleaned and cut at 4,000; lists capped, then cut references, CNA entries, CPE matches, package ranges, each with an omitted count |
| `get_fix_status` | `internal/mcpserver/fixstatus.go` | Every release summary kept with `package_entry_count`; an explaining entry per release, then whole packages round-robin; cuts counted per release and at the root |
| `check_components` | `internal/mcpserver/check.go` | 1 to 16 items; index partition of answered and unanswered; partial results as error results of kind `partial`; distinct causes bounded at 4,000; compact answers never cut |
| Shared tool parts | `internal/mcpserver/tools.go`, `results.go`, `catalog.go` | Typed registration through `run`, `partialResult`, schema builders, links, refusal of a route minimum role that is not a role |

## Key implementation decisions

- **Recorded causes are described with `context.WithoutCancel`** — `describeError` reads the context before the error, so the call's own context would relabel an earlier candidate-limit refusal as a cancellation once the call has ended. The whole call's outcome still uses `describeCallError` with the real context.
- **The stopping cause is first in the cause list and cut last** — causes are deduplicated by kind, status, problem type and `type_omitted`; cuts go: other causes' error entries past two, their details, causes past the fourth, other causes from the end, then the first cause's entries and detail.
- **A compact answer over 2,560 characters is withheld** — the item becomes unanswered with a fixed `result_too_large` cause and no verdict. The per-item reserve is the threshold, which keeps the size proof simple.
- **Fill order** — compact answers and unanswered entries first, then each answer's component echo in index order, then evidence round-robin by item, an item stopping at its first advisory that does not fit. If the filled result were over budget the compact result is kept.
- **The partition is built defensively** — an input index the client's merged run neither answered nor listed becomes unanswered with an internal cause, so every index is in exactly one list by construction.
- **Each schema form has its own `id` schema** — the SDK resolves a schema only when it is a tree; sharing one `*jsonschema.Schema` between the three `oneOf` forms panics in `AddTool`.

## Gotchas discovered

- **The SDK lists tools sorted by name**, not in registration order: tests that compare `tools/list` with the catalog's order compare sorted names.
- **A watch-scoped key must be stored with role member** — strict identity answers 500 for a watch key with any other role, which shows up in an SDK client as an `initialize` failure.
- **CVE-2026-109618 has no `cves` row in the corpus** (its Ubuntu records are stored under their own IDs); CVE-2025-14174 is the corpus CVE with Debian, Ubuntu and Red Hat fix status.
- **chi's Recoverer prints the stack when the request has no log entry** — the transport's panic subtests give their inner request a recording log entry, set by test middleware ahead of Recoverer.

## Quality checks

- **go build ./...:** pass
- **golangci-lint (internal/api, internal/mcpserver):** 0 issues
- **govulncheck (internal/mcpserver, internal/api):** no vulnerabilities
- **Tests:** `go test ./internal/mcpserver/` pass; `TestMCPTransport`, `TestMCPProtocol` pass; `TestMCPHTTP` (database) pass on its second run, after a first run that found test-data errors; the six spec and inventory guards pass. Worst-case check results measured through the renderer: 47,634 (16 answers), 47,896 (15 answers, one stopped, two causes), 47,743 (10 answers, 6 stopped); largest compact base 44,249 of 48,000.
