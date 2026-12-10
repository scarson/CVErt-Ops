# API key scope in the API surface

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), sections 2.2 (semantics) and 2.4 (API surface), and the create/list/whoami and context tasks in section 3

## What was built

| Change | Files | Description |
|---|---|---|
| Create body | `internal/api/apikeys.go` | `createAPIKeyBody` gains optional `scope` (`full` or `watch`; omitted or empty means `full`). Struct tags `enum`, `default` and `doc` document it in the served spec; `omitempty` keeps it out of `required`. |
| Validation | `internal/api/apikeys.go` | Order: name; role value; scope value (422 at `body.scope`, "scope must be full or watch"); watch scope with a role other than `member` (422 at `body.role`, "watch keys are member keys: ..."); then the check that the requested role does not exceed the caller's role (403). |
| Responses | `internal/api/apikeys.go` | `createAPIKeyResponse` and `apiKeyEntry` always carry `scope`, from the stored row. |
| Audit and security event | `internal/api/apikeys.go` | The `create` / `api_key` audit entry's new state and the `EventAuthAPIKeyCreated` details both carry `scope`, beside `role`. |
| Request context | `internal/api/context.go`, `internal/api/middleware_auth.go` | `ctxAPIKeyScope` (string) is set in `tryAPIKeyAuth` from the stored key row, beside `ctxAPIKeyRole`. Nothing enforces it yet; a later step of the plan adds the route check. |
| whoami | `internal/api/whoami.go` | `api_key.scope` (`enum:"full,watch"`), read from `ctxAPIKeyScope`. |
| OpenAPI artifacts | `openapi.json`, `web/src/lib/api/schema.d.ts` | Regenerated. |
| Tests | `internal/api/apikeys_test.go`, `internal/api/whoami_test.go`, `internal/api/audit_integration_test.go` | Watch key created by a member caller (201, `scope: watch`); omitted and empty scope give `full`; watch with viewer or admin role gives 422 at `body.role` for owner, admin and member callers, including a member asking for admin, which would otherwise be the role-cap 403; `admin`, `WATCH` and `Full` give 422 at `body.scope`; list shows both scopes; whoami shows `full` and `watch`; audit new state and security event details carry the scope. |

## Key implementation decisions

- **whoami reads the scope from the request context, not from the key row it already loads.** That makes the whoami test the proof that `tryAPIKeyAuth` sets `ctxAPIKeyScope`, which the later enforcement step depends on.
- **The audit entry and the security event record the validated request scope** (`full` after defaulting), matching how they record the role.

## Gotchas discovered

- **Before the handler change, an unknown `scope` already answered 422 at `body.scope`**, because `decodeJSON` refuses unknown properties ("unexpected property"). The invalid-scope test therefore also checks that the message names `full` and `watch`, so it fails unless the handler's own check runs.
- **openapi-typescript marks a property with a `default` as non-optional** in `schema.d.ts`, so `CreateAPIKeyBody.scope` is typed as required there though the spec does not list it in `required`. No frontend code creates keys today.
- **A new worktree has no `web/node_modules`**: `npm run generate-api` fails with "'openapi-typescript' is not recognized". Run `npm ci` in `web` first.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'APIKey|Whoami|TestOpenAPI'`: 65 top-level tests pass (150 including subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
