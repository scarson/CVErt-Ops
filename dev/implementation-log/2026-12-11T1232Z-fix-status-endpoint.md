# Fix-status endpoint

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: the endpoint)
> **Follows:** `2026-12-11T1225Z-fix-status-input-read-in-one-snapshot.md` (`Store.FixStatusInput`, the read this endpoint uses)

## What was built

| Change | Files | Description |
|---|---|---|
| `GET /api/v1/cves/{cve_id}/fix-status` | `internal/api/cves.go` (route), `internal/api/cves_fix_status.go` (handler and types) | Authenticated like the other `/cves` routes, not org-scoped. Reads `Store.FixStatusInput`, assembles with `fixstatus.Assemble(input, time.Now().UTC())`. Unknown CVE: 404 `CVE not found`, as `get-cve-sources` answers. |
| Response types | `internal/api/cves_fix_status.go` | `CVEFixStatus`, `CVEFixStatusRelease`, `CVEFixStatusPackage` carry the API documentation: `doc` text, `enum` tags on statuses, sources, package kinds and `fixed_at_source`, and pointer fields for the nullable `cve_status`, `published`, `days_unfixed`, `fixed_version`, `fixed_at`, `fixed_at_source`. `fixStatusBody` converts `fixstatus.Response` to them. |
| Logging of unreadable sources | `logUnreadableFixStatusSources` | When `sources_unavailable` is not empty, a warn log with `cve_id`, `sources` and `unreadable_source_ids` (`Response.UnparsedSourceIDs`), through the request's logger (`internal/log`), so an operator can find the bad rows. |
| Watch-scoped API keys | `internal/api/key_scope.go`, `internal/api/key_scope_inventory_test.go` | The route is allowed for watch keys, and listed in the route inventory with disposition allow. |
| Spec access | `internal/api/openapi_security.go` | `operationAccess` entry: any authenticated caller, as for the other `/cves` routes. Without it the spec build panics. |
| Spec and web client | `openapi.json`, `web/src/lib/api/schema.d.ts`, `internal/api/openapi_test.go` | `/cves/{cve_id}/fix-status` added to the expected paths; both files regenerated. The web schema diff is additions only. |

## Key implementation decisions

- **API mirror types with a conversion, not huma tags on `fixstatus`.** huma names a schema after its Go type, so `fixstatus.Response`, `Release` and `Package` would become schemas named `Response`, `Release` and `Package`, and huma panics when two types share a name. The repository already documents the version check this way (`internal/api/check.go` mirrors `check.Results`, kept in step by `TestCheckResponseTypesMatchResults`). `TestFixStatusResponseTypesMatch` does the same here, and also requires `fixStatusBody` to carry every field of a fully filled `fixstatus.Response` into identical JSON. `fixstatus` stays free of API documentation.
- **Nullable fields are always present** and are `null` when empty, as in the plan's example response and the version check response; they are not omitted as in `CVEItem`. Arrays are never null: the conversion turns a nil slice into `[]`.
- **`fixed_at_source` lists `null` in its enum** through `TransformSchema` and the version check's `enumsAllowNull`, which `TestOpenAPISpec_NullableEnumsListNull` (merged from dev in this branch) requires. `cve_status` has no enum: it is the feed's text, in the feed's case.
- **The handler stays thin:** the Red Hat withdrawn rule and the snapshot read live in `fixstatus` and `store`.
- The enum tag values repeat the `fixstatus` constants as text. Nothing checks that a status added to `fixstatus` is added to the tag.

## Quality checks

- **Red runs:** before the route existed, `TestOpenAPISpec` failed on the missing path and `TestKeyScopeRouteInventory` on an inventory entry with no route; before the watch-scope entry, the inventory test failed on `watch key allowed = false`. The new handler tests did not compile before the types existed.
- **Tests:** `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus'` passes: `TestGetCVEFixStatus_SeededCorpus` (CVE-2025-14174 from `testutil.SeedCorpus`: Debian 12 `webkit2gtk` fixed in `2.50.4-1~deb12u1`, dated `first_seen` from the seeding run and never from the tracker record's published date, with `wpewebkit` unfixed so the release is `affected_no_fix` with a positive `days_unfixed`; Ubuntu 22.04 LTS fixed version; Red Hat `enterprise_linux:8` `webkit2gtk3` fixed in `0:2.50.4-1.el8_10` by RHSA-2025:23663, dated 2025-12-18 from the `distribution_advisory`, package kind `source`, `lists_fixes_only` true, beside a `not_affected` Firefox state; CVE-2024-23897 with `releases: []`), `TestGetCVEFixStatus_UnknownRejectedAndUnauthenticated` (404; a CVE rejected by MITRE with a Debian fix gives `releases: []` and its status; 401 without credentials), `TestLogUnreadableFixStatusSources`, `TestFixStatusResponseTypesMatch`.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'KeyScope|OpenAPI|TestResponseEncoding|TestGetCVESources|TestCheckResponseTypesMatchResults'` passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/... ./internal/fixstatus/...`: 0 issues.
- `cd web && npm ci && npm run generate-api && npm run type-check` passes.
