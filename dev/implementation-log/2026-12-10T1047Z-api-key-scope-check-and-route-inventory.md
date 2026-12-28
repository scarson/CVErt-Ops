# API key scope check and route inventory

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), sections 2.2 (the watch allow-list) and 2.3 (enforcement keyed on the matched root-router pattern, route inventory test)

## What was built

| Change | Files | Description |
|---|---|---|
| Allow-list | `internal/api/key_scope.go` | `watchScopeRoutes`: one map of the 12 method + pattern keys a watch key may call (whoami; the three `/cves` reads; list and get watchlists; list, add and replace watchlist items; delete a watchlist item; list alert events; version check). |
| Normalisation | `internal/api/key_scope.go` | `normaliseRoutePattern`: `/*/` to `/`, trailing `/*` removed, duplicate slashes collapsed, trailing `/` removed except for the root; an empty result is `/`. Used by the request-time match and by the inventory test. |
| Route match | `internal/api/key_scope.go` | `matchedRoutePattern`: `(*chi.Mux).Find` on the root router with a fresh route context, on `r.URL.RawPath` if set, else `r.URL.Path`, as chi routes. |
| Decision | `internal/api/key_scope.go` | `keyScopeAllows(root, scope, r)`: `full` allows; `watch` allows an allow-listed match and a request that matches no route (chi then answers 404 or 405), and refuses any other match; any other scope, or `watch` with no root router, is refused. |
| Root router reference | `internal/api/server.go` | `Server.rootRouter`, set in `Handler()` to the router it returns. |
| DB-free server helper | `internal/api/openapi_test.go` | `newDBFreeTestServer` returns the `*Server` that `newOpenAPITestHandler` builds, so tests can read `rootRouter`. |
| Tests | `internal/api/key_scope_test.go`, `internal/api/key_scope_inventory_test.go` | Normalisation table; the patterns chi reports for the production router; the decision for each scope and the fail-closed cases; `RawPath` matching; the route inventory (180 entries, every registered route with an allow or deny decision) checked against `chi.Walk` and against the decision for watch and full keys. |

The check is not yet called from the authentication path; the next commit wires it into `tryAPIKeyAuth`.

## Key implementation decisions

- **`Find`, not `Match` then `RoutePattern`.** `Find` returns the pattern joined across mounted sub-routers from the same tree walk routing uses; a fresh route context leaves the request's own routing state alone.
- **The inventory is written out by hand**, not derived from the allow-list, and the test also fails if an allow-list key is not a registered route, or if two registered patterns normalise to the same key (they would then share one decision).
- **Each inventory entry is requested with concrete parameter values** (`x-<name>`, which no literal segment uses) and the test asserts the request matched the entry's own pattern before checking the decision, so an allow entry cannot pass by matching no route.

## Gotchas discovered

- **chi v5.5.0 reports sub-router roots with a trailing slash.** Routes registered as `Get("/")` inside `Route("/{id}")` appear in `chi.Walk` as `/api/v1/orgs/{org_id}/watchlists/{id}/`, and `Find` returns `.../watchlists/{id}` for a request without the slash and `.../watchlists/{id}/` for one with it. All normalise to `.../watchlists/{id}`.
- **`Find` returns a mount's own pattern whatever the method.** `GET /api/v1/orgs` returns `/api/v1/orgs` though the orgs sub-router has only `POST /`; chi answers that request 405. A watch key gets 403 there, because the allow-list holds no such key. The mount pattern normalises to the key of the sub-router's `/` route with the same method, so for any allow-listed key the handler chi runs is the allow-listed one.
- **The SPA fallback `r.Handle("/*", ...)` is walked once for each of the 10 methods chi knows** (including `QUERY`), and `/*` normalises to `/`. It needs no credentials, so the scope check never runs there; the inventory records it as deny.
- **A request with no matching route returns `""` from `Find`**, including an unmatched path below `/api/v1/orgs/{org_id}` (the org sub-router's middleware, which authenticates, runs before its route lookup).

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestNormaliseRoutePattern|TestRootRouterPatterns|TestKeyScope'`: pass (no database needed).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
