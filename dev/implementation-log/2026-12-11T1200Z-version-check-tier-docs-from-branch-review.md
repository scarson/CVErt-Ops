# Version check tier docs: fixes from the whole-branch review

## What was built

Documentation only, from the final whole-branch review of the exploitation-tiers branch:

- `stale` (API doc and PLAN.md §16) also names an unknown EPSS score date, which the code already treats as stale.
- The item `priority` doc names the tier order, as the plan asks the served OpenAPI to.
- PLAN.md §16 says advisories that cannot be evaluated sort after `other`.
- `dev/plans/2026-11-08-version-check-endpoint-design.md` (the endpoint's full contract) gains dated amendments: the listing order is by tier first, and the response's new fields are defined in PLAN.md §16 and the served spec.
- The `epss_threshold` doc no longer mentions null, which the published schema (a plain optional number) does not allow; the handler still reads null as the default.
- `openapi.json` and `web/src/lib/api/schema.d.ts` regenerated.

## Decisions

Not changed: the spec publishes nullable enums (`priority`, like the existing `reason` fields) whose `enum` list has no `null`. That is the existing pattern for every nullable enum here; fixing it belongs in one change for all of them.

## Quality checks

`TestOpenAPISpec`, `TestCheckResponseTypesMatchResults` and `TestResponseEncoding` pass after regeneration. The full suite passed at 434280bb, before these doc-only edits.
