# Served spec: nullable enums list null

## What was built

`CheckAdvisory` and `CheckItemResult` implement huma's `SchemaTransformer`; `enumsAllowNull` (`internal/api/check.go`) adds `null` to the enum values of each nullable property. That covers the five nullable enums in the spec: `priority` on advisories and items, `reason` on both, and the advisory's `fix_major`. `TestOpenAPISpec_NullableEnumsListNull` walks both served documents (3.1 and the 3.0 downgrade) and fails on any schema that allows null but whose enum does not list it.

## Gotchas

From codex review round 1 of PR 289 (blocking). huma v2.37.3 marks a pointer field nullable (`type: [string, null]`, or `nullable: true` in 3.0) but builds `enum` from the struct tag alone. JSON Schema checks `enum` and `type` independently, so a validating client refused every `null` these fields carry, including the `reason: null` that predates the priority tiers. `web/src/lib/api/schema.d.ts` does not change: openapi-typescript already typed the fields `... | null` from `type`.

## Quality checks

- The new test failed on all five properties in both documents before the change and passes after.
- `go test ./internal/api/ -count=1 -run 'OpenAPI|Enum|Reason|Spec|TestCheckResponseTypesMatchResults|TestResponseEncoding'` passes; `openapi.json` regenerated; `npm run type-check` passes.
