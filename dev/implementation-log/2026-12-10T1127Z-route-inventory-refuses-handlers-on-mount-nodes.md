# API key scope: route inventory refuses handlers registered on a mount node

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the route inventory test

## What was built

| Change | Files | Description |
|---|---|---|
| Mount-node check | `internal/api/key_scope_inventory_test.go` | `mountNodeHandlers` walks `Routes()` recursively and describes every `Handlers` key other than `"*"` on a route that has `SubRoutes`. `TestKeyScopeRouteInventory` fails on each one for the production router (it reports none today). |
| Regression test | `internal/api/key_scope_inventory_test.go` | `TestMountNodeHandlers_DirectHandlerOnMount` builds a router with `/orgs` mounted (once through `Route`, once through `Mount`) and then `Get("/orgs/*", direct)`. It shows the request runs the direct handler, `Find` returns the child's `/api/v1/orgs/{org_id}/watchlists`, chi.Walk reports only the child route, and `mountNodeHandlers` reports `GET /api/v1/*/orgs/*`. |

## Key implementation decisions

- Verified against chi v5.5.0 source before the fix:
  - `routeHTTP` runs the handler `FindRoute` returns for the method, which is the direct one.
  - `Find` descends into `node.subroutes` whenever they exist, without looking at the method's handler.
  - `walk` recurses into `SubRoutes` and `continue`s past the node's own handlers.
  - For a mount node, `routes()` keeps `Handlers["*"]` (the mount handler, possibly wrapped by `With`) and hides method handlers equal to the `mSTUB` stub, so `"*"` is the only key chi itself puts there.
- The check is in the test, next to the inventory, rather than in the scope check at request time: the production router has no such handler, and the inventory test is where route registration is already checked.

## Gotchas discovered

- A handler can only be put on a mount node after the mount. `Mount` panics if the wildcard pattern already exists.
- Break-test: with the check made never to report, the regression subtests failed with `mountNodeHandlers = []`. The condition was then restored.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestMountNodeHandlers|TestWalkRouteKeys|TestKeyScopeRouteInventory|RootRouter'`: ok.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
