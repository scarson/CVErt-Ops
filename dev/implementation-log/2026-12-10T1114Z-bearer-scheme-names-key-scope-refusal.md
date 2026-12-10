# API key scope: the bearer scheme description names the scope refusal

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the OpenAPI security scheme

## What was built

| Change | Files | Description |
|---|---|---|
| Scheme description | `internal/api/openapi_security.go` | The `bearerAuth` description adds: a watch-scoped key gets 403 with problem type `urn:cvert:error:key_scope` on any route outside its allow-list. |
| Test | `internal/api/openapi_security_test.go` | `TestOpenAPISecurity_SchemesDeclared` checks that both served documents' `bearerAuth` description names the 403 and the problem type. No other test pinned the description text. |
| Spec | `openapi.json` | Regenerated. `web/src/lib/api/schema.d.ts` does not carry security scheme descriptions and is unchanged. |

## Key implementation decisions

- None beyond the text.

## Gotchas discovered

- Test first: before the change the new check failed on both documents with the old description text.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestOpenAPI'`: 16 top-level tests pass.
- Full suite: not run (plan section 4 runs it once before the pull request).
