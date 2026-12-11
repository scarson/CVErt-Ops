# Fix status drops a withdrawn Red Hat enrichment

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: data is read with withdrawn rows excluded, as the merge excludes them)

## What was built

`fixstatus.LiveRedHatEnrichment(rows, enrichment)` (`internal/fixstatus/assemble.go`) returns the Red Hat enrichment JSON to pass in `fixstatus.Input`, given the CVE's Red Hat `cve_sources` rows. It returns nil when the CVE has Red Hat rows and every one is withdrawn.

## Key implementation decisions

- **Why a separate decision:** the merge writes `cve_vendor_enrichment` from every Red Hat patch, withdrawn or not (`internal/merge/pipeline.go`, the vendor enrichment step), while `collapseSources` leaves withdrawn rows out of the canonical CVE. The fix-status view follows the merge: no live Red Hat row, no Red Hat entries.
- **A row whose JSON cannot be parsed keeps the enrichment:** it is not known to be withdrawn.
- **No Red Hat row keeps the enrichment unchanged.** The merge writes both together, so this case should not occur; the function does not guess.
- The Red Hat adapter never sets `IsWithdrawn` today, so this guards against a future adapter change and a hand-ingested withdrawn patch.

## Quality checks

- `TestLiveRedHatEnrichment` (6 cases) failed to build before the function existed and passes after. `go test ./internal/fixstatus/ -count=1` passes.
- `golangci-lint run --allow-parallel-runners ./internal/fixstatus/...`: 0 issues.
