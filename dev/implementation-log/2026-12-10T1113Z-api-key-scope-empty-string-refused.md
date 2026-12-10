# API key scope: an empty scope is refused, and scope is optional in the spec

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to API key creation

## What was built

| Change | Files | Description |
|---|---|---|
| Pointer scope | `internal/api/apikeys.go` | `createAPIKeyBody.Scope` is `*string`. Only an omitted or JSON null scope defaults to `full`. `"scope": ""` is an unknown scope and gets 422 at `body.scope`, as the schema enum (`full`, `watch`) says. |
| No default tag | `internal/api/apikeys.go` | The `default:"full"` tag is gone and the doc text says "Omitted or null means full." The generated TypeScript type is now `scope?: "full" \| "watch"`. |
| Tests | `internal/api/apikeys_test.go` | `TestCreateAPIKey_DefaultScopeFull` covers omitted and null. `TestCreateAPIKey_InvalidScope` adds `""`, and its subtests are named with the quoted scope so the empty one is readable. |
| Spec | `openapi.json`, `web/src/lib/api/schema.d.ts` | Regenerated. |

## Key implementation decisions

- JSON null is treated as omitted, as the API does for its other optional fields. The spec does not mark the field nullable.
- The handler resolves the scope into a local `scope` and passes it to the store, the security event and the audit entry.

## Gotchas discovered

- Test first: before the change, `TestCreateAPIKey_InvalidScope/""` failed with "got 201, want 422 at body.scope" and the created key had scope `full`.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'APIKey|Whoami|TestOpenAPISpec'`: 61 top-level tests pass (84 subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
