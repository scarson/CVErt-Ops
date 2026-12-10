# Tombstone clears KEV ransomware use and KEV dates

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

`TombstoneCVE` (`internal/store/queries/cves.sql`) sets `kev_ransomware_use = false`,
`kev_date_added = NULL` and `kev_due_date = NULL` in the same statement that clears `in_cisa_kev`.

## Why it is needed

A rejection from MITRE or NVD does not remove the KEV `cve_sources` row, so `resolve` still returns
the KEV values and `UpsertCVE` writes them; the tombstone that runs after the upsert is the step that
clears them, as it does `in_cisa_kev`.

## Quality checks

`go test ./internal/merge/ -run 'TestIngest_RejectionClearsKEVFields|TestIngest_TombstoneRejectedCVE'`
passes. `TestIngest_RejectionClearsKEVFields` merges the real KEV golden record of CVE-2021-44228,
then a MITRE rejection, and requires all four KEV values false or NULL; it failed before the change
with ransomware use and both dates still set.
