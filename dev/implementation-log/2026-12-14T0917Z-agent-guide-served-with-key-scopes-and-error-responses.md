# Agent guide served, with key scopes and error responses in the spec

> **Date:** 2026-12-14
> **Commits:** `fdac15a2`..`59579653` on `docs/agent-guide`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (section 5, the agent guide row; section 9 rows naming the agent guide)

## What was built

| Feature | Files | Description |
|---|---|---|
| Agent guide | `docs/agents.md` | Keys and whoami, the viewer, member and watch capability table, check item forms and verdicts, search filters, the alert-event polling recipe, watchlist upkeep for a scanner, errors and recovery, one limits table |
| Guide route | `docs/embed.go`, `internal/api/agent_guide.go`, `internal/api/server.go`, `internal/api/openapi_spec.go` | `GET /api/v1/agents.md`, public, `text/markdown; charset=utf-8`, the embedded file's bytes; a spec operation `get-agent-guide`; linked from `info.description` |
| `x-api-key-scopes` | `internal/api/openapi_security.go` | On every operation: empty for public, own-credential and session-only operations; `full` for one that takes API keys; `watch` too when its route is on the watch allow-list |
| Declared error responses | `internal/api/openapi_errors.go` | One table, by operation ID, of the 400 to 503 statuses each of the eighteen client operations can answer, with problem types and `Retry-After` |
| Spec text | `internal/api/openapi_spec.go` | Package and CPE list-change behaviour on the item add and both replaces; per-type item fields and limits; check request examples and bad-item outcomes |
| Guard | `internal/api/agent_guide_test.go` | The guide names every problem type the error table names; each limits-table number equals the constant named in its Source column |

## Key implementation decisions

- **The limits guard compares against constants by name, and lists the ones it cannot read** — `unguardedLimitSources` holds the rows whose value lives in an unexported constant of another package (`store.defaultCheckLimits`, `check.maxListedAdvisories`, `check.maxMatchedRanges`, `check.maxNameLen`) or in a literal (`middleware.RequestSize(1 << 20)`). A row whose Source is in neither map fails the test.
- **`docs/agents.md` is pinned to LF in `.gitattributes`** — a CRLF checkout would embed different bytes on Windows and break the guard's section and title matching.
- **No 503 declared for the CVE routes** — their handlers answer 503 only when the server has no store, which happens in database-free tests and never in `serve`.

## Gotchas discovered

- **gosec G101 fires on constant names** — description constants named `errNoCreds` and `errPasswordChange` were flagged as hardcoded credentials; renamed to `errUnauthenticated` and `errSessionMustChange`.
- **The check answers two kinds of 503, not three** — `check.go` has the busy and time-limit responses only; the untyped "dry-run not available" 503 is on the two dry-runs.

## Quality checks

- **go build ./...:** pass
- **golangci-lint (`./internal/api/... ./docs/...`):** 0 issues
- **Tests:** one red run of the five new tests (each failed on its missing feature, no container), then one green run of the five guards, `TestOpenAPISecurity_MatchesEnforcement` and the five new tests: all pass. Full suite not run.
