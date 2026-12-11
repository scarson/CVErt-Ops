# Unsaved-rule dry-run endpoint and the server-wide dry-run slot limit

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 5, handlers and routes: the unsaved-rule endpoint, the concurrency limit and the scoped-key inventory)

## What was built

| Change | Where |
|---|---|
| `POST /api/v1/orgs/{org_id}/alert-rules/dry-run`, viewer+, body `{logic, conditions, watchlist_ids, lookback_days}` decoded strictly. The first failing group answers 422: `body.lookback_days` (outside 1–365); `body.watchlist_ids[i]` for each ID that is not a UUID; `body.logic` (not `and`/`or`, checked before the DSL parser, which reports it without a location); DSL errors at `body.conditions[i]` (`.<field>` appended when the error names one) or `body.conditions`, warnings left out and not blocking; `body.watchlist_ids` when `ValidateWatchlistsOwnership` is false. The rule is compiled with `dsl.Compile(rule, uuid.Nil, store.AlertRuleDSLVersion, orgID, ids)`, never cached, and evaluated with `Evaluator.DryRunRule`. | `internal/api/alert_rules.go` (`dryRunUnsavedRuleHandler`, `dryRunRuleBody`, `parseWatchlistUUIDsAt`, `dslErrorDetails`), `internal/api/server.go` |
| `store.AlertRuleDSLVersion` (1) names the DSL version `CreateAlertRule` stores, so the unsaved dry-run compiles with the same version. | `internal/store/alert_rule.go` |
| `parseWatchlistUUIDs` is built on `parseWatchlistUUIDsAt`, which reports every malformed index instead of stopping at the first. Create and update behave as before. | `internal/api/alert_rules.go` |
| `Server.dryRunSem` with `maxConcurrentDryRuns = 2`, taken without waiting after request validation and before evaluation, in both dry-run handlers. A refused request answers 503, `Retry-After: 1`, "all dry-run slots are in use; retry shortly". | `internal/api/alert_rules.go`, `internal/api/server.go` |
| The route is in the scoped-key inventory as `scopeDeny`, and `TestKeyScope_ThroughServer` checks a watch key gets the 403 `urn:cvert:error:key_scope` problem on it. | `internal/api/key_scope_inventory_test.go`, `internal/api/key_scope_integration_test.go` |
| OpenAPI: operation `dry-run-unsaved-alert-rule` (viewer), with the shared dry-run description, the 422 locations and the watch-key refusal; the shared description adds the 2-slot limit. `openapi.json` and `schema.d.ts` are regenerated. | `internal/api/openapi_spec.go`, `internal/api/openapi_security.go`, `internal/api/openapi_test.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` |

## Decisions

- `dslErrorDetails` is not used by create and update. Their mapping differs in one case: an error in condition i with no field name (a condition whose `field` is empty or missing) is located at `body.conditions` by create and update and at `body.conditions[i]` here; create and update also list warnings in a blocked 422. Changing create and update was out of scope.
- The `{}` body of the unsaved endpoint answers 422 at `body.logic`, which is how `TestDryRun_RouteOrder` tells the unsaved handler from the `{id}` routes (those answer 400 `invalid id`). chi matches the static segment before `{id}` whatever the registration order.

## Gotchas

- In `open` registration mode only the first user gets an org; the cross-org test creates Bob's org with `CreateOrg` and `CreateOrgMember`.
- The free tier's API burst is about 10 requests, so the dry-run fixture puts Alice's org on the enterprise tier; the refusal table alone sends over 20 requests.

## Quality checks

- Red first: the inventory test found the route unregistered and matched by `{id}`; the unsaved endpoint answered 405; with both slots taken the saved endpoint still answered 200.
- `go test ./internal/api/ -count=1 -run 'DryRun|KeyScope|OpenAPI|TestResponseEncoding|TestSpec|Bugfix|TestAlertRule|Validate'`: pass.
- `GENERATE_OPENAPI=1 go test ./internal/api/ -run '^TestOpenAPISpec$'`, then the OpenAPI tests without it: pass. `npm run generate-api`, `type-check`, `lint`, `vitest --run`: pass.
- `go build ./...`; `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/... ./internal/store/...`: 0 issues.
