# Unreadable Red Hat source row reported

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a review finding on the pull request: a Red Hat `cve_sources` row whose JSON cannot be parsed was silently treated as live

## What was built

| Change | File | Description |
|---|---|---|
| Input | `internal/fixstatus/assemble.go`, `internal/store/fix_status.go` | `fixstatus.Input` gains `RedHatSources`, the CVE's Red Hat `cve_sources` rows with withdrawn rows included, and `RedHatEnrichment` is the stored enrichment as read. `FixStatusInput` passes both; it no longer decides liveness. |
| Liveness in Assemble | `internal/fixstatus/assemble.go` | `liveRedHatEnrichment` (unexported) keeps the rule: the enrichment is dropped only when there are rows and all are withdrawn; an unreadable row keeps it. It also returns the unreadable rows' source IDs. `Assemble` adds `redhat` to `sources_unavailable` for them and merges the IDs with the OSV ones into `UnparsedSourceIDs` (sorted, without duplicates), which the handler logs. |
| Docs | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts`, `web/src/components/cve/CveFixStatus.vue` | `sources_unavailable` says a Red Hat source record that cannot be read is listed while the Red Hat entries are still given. The UI note reads "Some data from ... could not be read". |
| Tests | `internal/fixstatus/redhat_live_test.go`, `internal/fixstatus/assemble_test.go`, `internal/store/fix_status_test.go` | Pure cases: an unreadable Red Hat row with its enrichment still answering; unreadable rows of both sources with one shared source ID reported once; withdrawn Red Hat rows dropping the entries. Store: the input carries the CVE's Red Hat row, and `TestFixStatusInput_WithdrawnRedHatRowDropsRedHatEntries` checks through `fixstatus.Assemble` that the withdrawn row leaves no Red Hat release. |

## Key decisions

- **Liveness moved into `Assemble`.** Parsing the Red Hat rows where the OSV rows are parsed gives one path for both sources' unreadable rows: `sources_unavailable`, `UnparsedSourceIDs` and the handler's warn log. The store reads; `Assemble` decides.
- **No store or handler test with a corrupt Red Hat row.** Making one needs a raw SQL update of `cve_sources.normalized_json`, which the merge cannot produce. The handler logs `UnparsedSourceIDs` whatever the source, and `TestLogUnreadableFixStatusSources` covers that call.
- **A Red Hat source ID can equal an OSV one.** The Red Hat row's source ID is the CVE ID, as is an OSV CVE record's. The merged list holds it once; the log's `sources` field says which feeds had unreadable data.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/store/ -count=1 -timeout=600s -run FixStatus`: 5 tests pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `npx vitest run src/components/cve/__tests__/CveFixStatus.test.ts`: 45 tests pass.
