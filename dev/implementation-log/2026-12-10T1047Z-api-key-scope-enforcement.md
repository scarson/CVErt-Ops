# API key scope enforcement in the authentication path

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), section 2.3 (enforcement at the point the key is accepted, tests through real handlers) and the scope-check task in section 3

## What was built

| Change | Files | Description |
|---|---|---|
| Enforcement | `internal/api/middleware_auth.go` | `tryAPIKeyAuth` calls `keyScopeAllows(srv.rootRouter, key.Scope, r)` after the key is accepted (hash match, creator enabled, last-used recorded) and before the context is built and `next` runs. A refusal writes 403 with problem type `urn:cvert:error:key_scope` and detail "this API key has scope watch, which does not allow this operation", and returns true (response sent). The scope comes from the stored key row. |
| Integration tests | `internal/api/key_scope_integration_test.go` | One fixture (the enterprise-tier security fixture), a member who creates a watch key and a full key through `POST .../api-keys` with a session. Subtests: the watch key on every allowed route family (item add, replace, list, delete; get and list watchlists; alert events; check; the three `/cves` huma reads; whoami); the watch key refused with the key-scope problem on alert-rule create, channel create, key create and list, watchlist create, patch and delete, org read and an admin route, with the watchlist and key list unchanged afterwards; full keys (admin creates a channel, member does the refused member-level calls) succeeding; the owner's session creating an alert rule; an escaped-slash path; an unmatched path (404) and a DELETE-only route requested with GET (405). |

## Key implementation decisions

- **One enforcement point.** `tryAPIKeyAuth` is the only code that accepts API keys: `RequireAuthenticated` calls it for chi routes, and `requireAuthHuma` (the huma operations in `cves.go`) wraps `RequireAuthenticated`. A search for `LookupAPIKey`, `HashAPIKey` and `Authorization` finds no other path; `requireSCIMAuth` reads a Bearer token too, but looks it up as a SCIM token in the SCIM configuration, so an API key there is a 401.
- **The scope check runs before RBAC and before the site-admin check**, so a member watch key on admin+ channel create, and on `/admin/...`, gets the key-scope problem, not the RBAC one.
- **Last-used is recorded before the scope check**, so a refused request still shows the key as in use.
- **Sessions are never checked**; a full key never reaches the route match.

## Gotchas discovered

- **No huma operation that accepts API keys is refused for watch keys**: the only huma operations behind `requireAuthHuma` are the three `/cves` reads, all allowed. The huma auth and MFA operations do not accept API keys. The tests therefore cover a huma allow, and the refusals on chi routes and the mounted watchlist routes.
- **The escaped-path case needs a route pair whose decision differs by path form.** `DELETE .../watchlists/{id}%2Fitems%2F{uuid}` decodes to a watchlist item DELETE (allowed) but chi routes the raw path to the watchlist DELETE. A full member key reaches the watchlist DELETE handler (400 "invalid id"), and the watch key is refused by scope for the same route, so the decision and chi's routing agree.
- **Before the check was wired, admin routes already refused every API key** (`RequireSiteAdmin`, "API keys cannot access site admin routes"); the watch key now gets the key-scope problem there first.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'Scope|APIKey|Whoami|RootRouter|NormaliseRoutePattern|RequireAuthenticated|TryAPIKeyAuth|OpenAPISecurity|AuditLog_RecordsActingAPIKey'`: 73 top-level tests pass (111 including subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
