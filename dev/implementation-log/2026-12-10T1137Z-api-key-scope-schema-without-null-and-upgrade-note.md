# API key scope schema without null, and the rolling-upgrade note

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope); fixes from the third codex review round on pull request 284

## What was built

| Change | Files | Description |
|---|---|---|
| Schema | `internal/api/apikeys.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | `createAPIKeyBody.Scope` loses its `nullable` tag and its doc says only that an omitted scope means full. The served schema is `type: string` with `enum: [full, watch]`, optional; the TypeScript type is `scope?: "full" \| "watch"`. The handler still treats JSON null as omitted, as it does for other optional fields, but the schema no longer promises it. |
| Test | `internal/api/openapi_test.go` | `TestOpenAPISpec_APIKeyScopeOptional` asserts the 3.1 type is `string` and the 3.0 schema is not nullable. It failed first on the nullable schema. |
| Upgrade note | `PLAN.md` §7.1 | A binary older than migration 000067 accepts a watch key as a full key, so during a rolling upgrade watch keys are created only after every API server enforces scope; the down migration revokes live watch keys for the same reason. |

## Key implementation decisions

- **Why not `nullable`:** in both OpenAPI 3.1 (a `[string, null]` type union) and 3.0 (`nullable: true`), an `enum` without null still rejects null under a strict JSON Schema validator, so the nullable schema promised something strict clients could not send. huma turns a `null` in the enum tag into the string `"null"`, so a correct nullable enum would need a schema hook for one field. Documenting only `full` and `watch` is accurate and simpler.
- **No version gate on watch-key creation:** the project has no deployments yet, and a gate would need a fleet-version signal the server does not have. The rule is written down in PLAN.md instead.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'APIKey|TestOpenAPI'`: ok.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
