# Fix-status input read in one snapshot

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: data is read in one read-only transaction)

## What was built

| Change | Files | Description |
|---|---|---|
| `Store.FixStatusInput(ctx, cveID)` | `internal/store/fix_status.go` | Returns the `fixstatus.Input` of a CVE, or nil for an unknown CVE: the CVE row's status and `date_published`, the `osv` `cve_sources` rows and `cve_fix_first_seen` rows of the CVE and of its per-CVE tracker records (`check.TrackerIDsFor`), and the Red Hat `cve_vendor_enrichment` JSON passed through `fixstatus.LiveRedHatEnrichment`. Timestamps are returned in UTC. |
| `withCorpusSnapshotTx` | `internal/store/store.go` | A read-only REPEATABLE READ transaction for reads of the global CVE corpus. It sets neither `app.org_id` nor `app.bypass_rls`: corpus tables have no RLS. |
| Queries `ListFixStatusSources`, `ListFixStatusFirstSeen` | `internal/store/queries/cves.sql` | Take `cve_id = ANY(@cve_ids::text[])`. The sources query returns the `osv` and `redhat` rows, withdrawn rows included: `fixstatus.Assemble` leaves withdrawn OSV rows out, and `LiveRedHatEnrichment` reads the Red Hat rows. |

## Key implementation decisions

- **A new snapshot helper rather than `withOrgSnapshotTx`.** The existing read-only snapshot helper sets `app.org_id`, and this endpoint has no org. Setting `app.bypass_rls` (`withBypassTx`) would widen access for no reason, since the tables read have no RLS.
- **The store returns `fixstatus.Input`.** The store already imports `internal/check`; `internal/fixstatus` imports only `check`, `ecosystem` and `feed`, so there is no cycle. The read contract (which rows the input must hold) sits beside the read.
- **Red Hat rows are taken only under the CVE's own ID**, since the enrichment is keyed by the CVE ID. Tracker records never carry Red Hat rows.
- The existing `GetVendorEnrichment` query reads the enrichment; no new query.

## Quality checks

- `go test ./internal/store/ -count=1 -timeout=600s -run FixStatus`: 4 tests pass, as the application role (`AppStore`). Mutations checked: reading only the CVE ID (no tracker IDs) fails the tracker-rows test on the OSV rows and the first-seen rows; passing the enrichment without `LiveRedHatEnrichment` fails the withdrawn test. Both restored.
- `sqlc generate`: only `internal/store/generated/cves.sql.go` has content changes; the line-ending-only changes were restored.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
