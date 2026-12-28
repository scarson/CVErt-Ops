# Plan: scoped API keys (a "watch" scope)

Date: 2026-12-10. Author: Claude, for Sam. Status: approved for execution by Sam on 2026-12-10, with the codex plan review findings (`dev/plans/reviews/2026-12-10-feature-plans.codex-review.md`) applied.

## 1. Goal

Let an org create an API key that can do only the work of keeping a watchlist in step with installed software and reading what matches, and nothing else. The main user is an automated agent (a patching agent, a CI job, the planned MCP server) that reads attacker-controlled CVE text: if a prompt injection steers it, a narrowly scoped key limits the damage to watchlist items.

Today a key acts with `min(creator's current org role, key.role)` (`internal/api/role.go` `capToKeyRole`, applied in `internal/api/middleware_rbac.go`). The narrowest key that can add watchlist items is a member key, which can also create and delete alert rules, channels, saved searches and other keys. `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` (section 1, "Not in scope") defers scoped keys (requirement AUTH-3) and makes agents read-only with viewer keys; this plan supplies the missing middle.

## 2. Design

### 2.1 Data

Migration `000067_api_key_scope` (number assigned for this plan; see section 6 on renumbering):

- `ALTER TABLE api_keys ADD COLUMN scope text NOT NULL DEFAULT 'full'` with `CHECK (scope IN ('full', 'watch'))`.
- Existing keys become `full` and behave exactly as before.
- No index: the column is read only with the row already found by hash.
- Down migration drops the column.

### 2.2 Semantics

- `full`: today's behaviour, unchanged.
- `watch`: the key keeps its role cap, and in addition may call only these routes (method + chi route pattern):
  - `GET /api/v1/whoami`
  - `GET /api/v1/cves`, `GET /api/v1/cves/{cve_id}`, `GET /api/v1/cves/{cve_id}/sources` (read the shared corpus)
  - `GET .../orgs/{org_id}/watchlists`, `GET .../watchlists/{id}`
  - `GET`, `POST`, `PUT` `.../watchlists/{id}/items`, `DELETE .../watchlists/{id}/items/{item_id}`
  - `GET .../orgs/{org_id}/alert-events`
  - `POST .../orgs/{org_id}/check` (version check)
  Everything else answers 403 with problem type `urn:cvert:error:key_scope` and a detail naming the key's scope. Use the exact patterns registered in `internal/api/server.go` and `internal/api/cves.go`; the list above names them in the order they appear there.
- A watch key must have role `member` (it writes watchlist items, which are member+). Creating a watch key with role `viewer` or `admin` is refused with 422 at `body.role`, with a message that watch keys are member keys. This keeps one meaning for a watch key and avoids a viewer watch key that cannot do its job. The create handler validates the scope and the watch-scope role **before** the existing check that the requested role does not exceed the creator's role, so a watch request with the wrong role always gets the 422 at `body.role` and not a role-cap error.
- Creating, listing and revoking keys are not on the watch list, so a watch key can never mint another key.

### 2.3 Enforcement (security-critical)

- **Deny by default, keyed on the matched route pattern**, not on raw path prefixes.
- **Where it is enforced:** in the authenticated API-key path that chi and huma routes share, at the point the key is accepted (`tryAPIKeyAuth` in `internal/api/middleware_auth.go` for chi routes and `requireAuthHuma` for huma operations; confirm the exact functions and that both go through one helper, and make them do so if they do not). A separate chi middleware mounted on one sub-router is not enough: huma operations and mounted sub-routers (the watchlist routes) do not all pass through the same chi middleware stack.
- **How the pattern is found:** match the request against the **root** router, not the sub-router the request has reached: `rctx := chi.NewRouteContext()`, then `root.Match(rctx, r.Method, routingPath)`, where `routingPath` is `r.URL.RawPath` if set, else `r.URL.Path` (the path chi itself routes on). Take `rctx.RoutePattern()` and normalise it (trailing `/*` from mounts and duplicate slashes, as chi's own pattern joining produces) before the lookup. The server keeps a reference to the root router for this.
- If the request matches no route, the check passes it through to the normal 404. If it matches a route not in the allow-list, 403.
- It does nothing for session-cookie requests and for `full` keys.
- The allow-list is one Go map in one file (`internal/api/key_scope.go`), so review sees the whole surface in one place.
- **Route inventory test.** The test holds an explicit inventory of **every** registered route, each `(method, pattern)` with a disposition, `allow` or `deny`, written out in the test (not derived from the allow-list). It walks every registered route with `chi.Walk` and fails if a walked route is missing from the inventory or an inventory route is not registered. For each entry it asserts the scope check's decision for a watch key matches the disposition. A route added later without a decision fails this test. Later plans that add routes add their entries here (for example the unsaved alert-rule dry-run, `deny`, and the CVE fix-status route, `allow`).
- **Through real handlers.** Beyond the decision test, integration tests send real requests with a watch key through the full server for at least one chi route, one huma route and one mounted watchlist route in each disposition, so that the enforcement point is proven to run on every routing path.
- The context gains `ctxAPIKeyScope`, set beside `ctxAPIKeyRole` in `tryAPIKeyAuth` (`internal/api/middleware_auth.go`), read from the stored row, never from the request.

### 2.4 API surface

- `POST /orgs/{org_id}/api-keys` body gains optional `scope` (`full` default, `watch`). Unknown values: 422 at `body.scope`.
- List entries and the create response include `scope`.
- `GET /whoami` reports `api_key.scope` for key-authenticated callers.
- The served OpenAPI spec (`internal/api/openapi_spec.go` `registerAPIKeysSpecOps`) documents the field and the 403 problem type.
- Audit: the create entry (`apikeys.go`, action `create`, entity `api_key`) records the scope; the `EventAuthAPIKeyCreated` security event carries it too.

### 2.5 Not in scope

- More scopes than `watch`, OAuth scopes for MCP, per-key rate limits, key rotation, frontend UI for key management (there is no key UI today).

## 3. Tasks

Each task is test-first: write the failing test, see it fail for the expected reason, implement, see it pass.

1. **Migration.** Up/down SQL pair as in section 2.1 (`-- migrate:no-transaction` is not needed: no index). Regenerate sqlc after adding `scope` to `CreateAPIKey`, `LookupAPIKey`/`LookupAPIKeyByHash`, `ListOrgAPIKeys`, `GetOrgAPIKey` in `internal/store/queries/apikeys.sql`. Follow the CRLF-checkout rule for generated files (restore files with only line-ending changes). Test: a store test that creates a key without scope reads back `full`, and the check constraint refuses `'admin'`.
2. **Create/list/whoami.** Body field, validation (scope value; watch requires member), response fields, audit and security-event fields. Tests in `internal/api/apikeys_test.go` (or the existing key test file): create watch key as member → 201 with `scope: watch`; watch with viewer/admin role → 422 at `body.role`; bad scope → 422 at `body.scope`; list shows scope; whoami shows scope.
3. **Context.** `tryAPIKeyAuth` sets `ctxAPIKeyScope`. Test: a request with a watch key has the scope in context (through whoami).
4. **Scope check and allow-list.** `internal/api/key_scope.go` with the allow-list and the root-router match (section 2.3), called from the shared key-authentication path. Tests: (a) the full route inventory test; (b) integration tests with a real watch key through the full server: add an item, replace items, remove an item, list alert events, check, read a CVE → success; create an alert rule, create a channel, create a key, delete a watchlist, PATCH a watchlist → 403 `urn:cvert:error:key_scope`, covering chi, huma and mounted watchlist routes; (c) positive controls with `full` keys: an **admin** full key creates a channel (channel create is admin+), and a **member** full key performs the refused member-level calls; (d) a session-cookie user is unaffected; (e) a path with an encoded character (`RawPath` set) is matched the same way chi routes it.
5. **Docs.** PLAN.md section 7.1 (API key requirements) and the RBAC table in 7.3: document `scope`, the watch allow-list and the 403. Update the Appendix B key route lines. In `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, add one sentence where it defers scoped keys, saying a `watch` scope now exists (plan file name), without rewriting the design.
6. **Security review.** Run the project `security-review` skill on the diff (auth and tenant-isolation code). Fix findings.

## 4. Verification

- Targeted: `go test ./internal/api/... ./internal/store/... -count=1 -run 'APIKey|Scope|Whoami'` while working.
- `golangci-lint run --allow-parallel-runners`.
- Before the PR: `go test ./... -count=1 -timeout=600s` once (project rule for merging to `dev`).

## 5. Risks

- A route reachable by a watch key that should not be: mitigated by deny-by-default on the matched pattern and the walk test.
- Route patterns differ between chi-registered and huma-registered routes (huma paths use `{cve_id}` style too). The inventory test catches a mismatch, because an allow-listed pattern that never appears in the walk fails the test.

## 6. Execution notes

- Branch from local `dev`; PR to `dev`. New code files start with two `ABOUTME:` lines.
- Migration number: before opening the PR, rebase on `origin/dev`; if `000067` is taken, renumber to the next free number.
- Add an entry to `dev/implementation-log/` per commit, as `dev/implementation-log/README.md` describes.
