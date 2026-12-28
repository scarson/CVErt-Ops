# Merge writes the KEV columns, and the DSL executor reads them

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

| Feature | Files | Description |
|---|---|---|
| Upsert | `internal/store/queries/cves.sql`, `internal/store/generated/cves.sql.go`, `internal/merge/pipeline.go` | `UpsertCVE` inserts and updates `kev_ransomware_use`, `kev_date_added`, `kev_due_date`; `canonicalize()` passes the resolved values |
| Dynamic reads | `internal/store/dsl_executor.go` | `cveColumns` and `scanCVERow` read the three columns, so `ExecuteDSLQuery` and `SearchCVEs` return them in `generated.CVE` |
| Test helpers | `internal/testutil/seed.go`, `internal/testutil/seedcorpus.go` | `SeedCVEOpts` gains `KevRansomwareUse`, `KevDateAdded`, `KevDueDate`; `GoldenPatch` accepts `"kev"` |

## Key implementation decisions

- **Other projections of `cves` were left alone.** The alert-event CVE expansion
  (`ListAlertEvents`, `AlertEventCVE`), the delivery snapshot (`GetCVESnapshot`), the digest query
  (`DigestCVEs`) and the SBOM check enrichment (`store/check.go`) each select a few named columns
  for their own output; none of them is a mirror of the whole row. `GetCVE` and `ListCVEs` use
  `SELECT *` and got the columns from sqlc.

## Quality checks

- `go test ./internal/merge/ -run TestIngest_KEVFieldsFromGoldenCatalog` passes (real KEV golden
  records for a ransomware-linked and a non-ransomware CVE).
- `go test ./internal/store/ -run 'TestExecuteDSLQuery|TestSearchCVEs'` passes, including
  `TestExecuteDSLQuery_ReadsKEVFields`.
- `go build ./...` and `golangci-lint run` on merge, store and testutil: clean.
