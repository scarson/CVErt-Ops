# API key scope: the create body documents scope as nullable

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the published schema

## What was built

| Change | Files | Description |
|---|---|---|
| Nullable tag | `internal/api/apikeys.go` | `createAPIKeyBody.Scope` has `nullable:"true"`, so the schema allows the null its doc text and the handler accept. Without the tag huma drops nullability from a pointer field with `omitempty`. |
| Test | `internal/api/openapi_test.go` | `TestOpenAPISpec_APIKeyScopeOptionalAndNullable`: in the 3.1 spec, `CreateAPIKeyBody.scope` is not required, has type `[string null]` and enum `[full watch]`. In the served 3.0 document it is `type: string, nullable: true`. |
| Spec | `openapi.json`, `web/src/lib/api/schema.d.ts` | Regenerated. The TypeScript type is `scope?: "full" \| "watch" \| null`. |

## Key implementation decisions

- huma v2.37.3 accepts `nullable` with `enum` and does not add `null` to the enum list (a `null` in the enum tag would become the string "null" for a string schema). The check results in `internal/api/check.go` already use the same shape, a nullable string enum without `null` in the list. huma's own validator accepts null for a nullable schema before it checks the enum.

## Gotchas discovered

- Test first: before the tag, the new test failed with "type = string, want [string null]".

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestOpenAPISpec_APIKeyScopeOptionalAndNullable|TestCreateAPIKey'`: 13 tests pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./migrations/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
