# Live patch without enrichment removes it

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a second-round review finding on the pull request: a Red Hat record that stopped listing a fix kept its old enrichment row, so the endpoint showed the fix

## What was built

| Change | File | Description |
|---|---|---|
| Delete query | `internal/store/queries/vendor_enrichment.sql`, `internal/store/generated/vendor_enrichment.sql.go` | `DeleteVendorEnrichment` deletes the `(cve_id, source_name)` row. |
| Merge step 8.5 | `internal/merge/pipeline.go` | In the merge transaction, a patch that is not withdrawn and has no `VendorEnrichment` deletes its source's enrichment row. A patch with enrichment upserts as before. |
| Tests | `internal/merge/vendor_enrichment_integration_test.go` | Through `merge.Ingest` as the application role: a Red Hat record with an `affected_release`, then a live update without enrichment, leaves no row and no Red Hat release in `fixstatus.Assemble` of `FixStatusInput`. Another source's patch does not remove the Red Hat row. A withdrawn patch without enrichment keeps the row, and the view still shows no Red Hat release. |
| PLAN.md | §9.4 | States the rule. |

## Key decisions

- **Withdrawn patches keep their behaviour.** A withdrawn patch without enrichment leaves the row. For the fix-status view this is not the same bug: the view drops the enrichment once every Red Hat `cve_sources` row is withdrawn, and if the source is later reinstated, the next live patch writes or removes the row. Other readers of `cve_vendor_enrichment` (the CVE detail's vendor data) still see a withdrawn source's last enrichment; that was so before this change and is left as it is.
- **Delete on every live patch without enrichment, for every source.** KEV, MSRC and Red Hat, the feeds that send enrichment, each store one `cve_sources` row per CVE (`source_id` is the CVE ID), so their latest patch states their enrichment. For other feeds the delete finds no row; it is one primary-key delete per merge. MSRC and Red Hat send no enrichment when a record has none of its fields, and that now removes the row; that is the stated meaning.
- **`cvert_ops_app` already has DELETE** on `cve_vendor_enrichment` (migration 000029). The removal test runs as that role.

## Quality checks

- `go test ./internal/merge/ -count=1 -timeout=600s`: the whole package passes, since every merge runs the new step.
- `go test ./internal/store/ ./internal/api/ -count=1 -timeout=600s -run FixStatus`: pass.
- `golangci-lint run --allow-parallel-runners` on `internal/merge` and `internal/store`: 0 issues.
