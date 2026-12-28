# Agent guide review round 1 fixes

> **Date:** 2026-12-14
> **Commits:** `3039a9aa`..`d7e3abb8` on `docs/agent-guide`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (section 5, the agent guide row)

## What was built

| Feature | Files | Description |
|---|---|---|
| Guide corrections | `docs/agents.md` | Clearance coverage of `not_affected` and the `distro_lists_fixes_only` case of `unresolved`; the range limit as an advisory-level refusal; rate accounting limited to the agent operations, with push ingest pointed at whoami's `rate_limit` text; optional and partial `errors`; resolved rename collisions; `/cves` role, `x-own-credential` and public-route exceptions; item ID echo and index correlation; invalid items and top-level `data_complete`; stale when the age is unknown; busy, cancellation and a terminal instruction for one item; empty date filters; the single-item delete; whitespace-only namespaces; router 404 and 405 and the `default` response |
| Declared 422 | `internal/api/openapi_errors.go` | `get-cve-sources` and `get-cve-fix-status` refuse an empty `cve_id` path segment (`/cves//sources`) with 422 at `path.cve_id`, after authentication |
| Spec text | `internal/api/openapi_errors.go`, `internal/api/openapi_spec.go` | The same qualifications in the declared responses, the item add, and the check description |
| Guard | `internal/api/agent_guide_test.go` | A known limits row deleted from the guide fails the test |
| Go client | `internal/apiclient/gen/client.gen.go` | Regenerated after merging `origin/dev`, which brought the generated client |

## Gotchas discovered

- **The empty `cve_id` 422 needs an authenticated request** — huma runs the operation's auth middleware before it reads path parameters, so without a credential the answer is 401. The test runs against the database for that reason.

## Quality checks

- **golangci-lint (`./internal/api/... ./docs/... ./internal/apiclient/...`):** 0 issues
- **Tests:** red run of `TestOpenAPIErrorResponses_EmptyCVEIDDeclared` (422 observed and not declared); after the last change, one invocation of the five guards, `TestOpenAPISecurity_MatchesEnforcement`, the five earlier tests and the new one: all pass; `go test ./internal/apiclient/gen/`: pass. Full suite not run.
