# Upgrade test backfills the KEV columns through the KEV ingest handler

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066). Closes the merge-side task of that plan.

## What was built

`migrations/cve_kev_fields_backfill_test.go`, `TestCveKevFieldsMigration_BackfillThroughKEVIngest`,
on real Postgres:

1. Runs the real ingest handler (`ingest.HandlerWithFactory`) for `kev` against the golden
   catalogue, through an adapter wrapper that drops the three KEV fields from each patch. That is the
   state a database ingested by the adapter before this branch is in: the KEV `cve_sources` row has
   none of the keys, the `cves` columns hold their defaults, and the stored cursor holds the
   catalogue's `catalog_version`. The test asserts all three.
2. Control: runs the handler with the real adapter (`ingest.NewAdapter`) without the reset. The
   adapter skips an unchanged catalogue, so the columns stay at their defaults.
3. Runs `000066_cve_kev_fields.up.sql` with `runMigrationFile`, runs the handler again, and asserts
   CVE-2021-44228 has ransomware use and its two dates at 00:00 UTC.
4. Merges the MITRE golden record of the same CVE and asserts the KEV values survive.

Removing step 3's migration run makes the test fail with the columns still at their defaults.

## Key implementation decisions

- **In the `migrations` package**, where `runMigrationFile` (golang-migrate's statement splitter)
  lives, rather than a copy of it in `internal/merge`.
- **MITRE, not NVD, for the second feed.** `testutil.GoldenPatch(t, "nvd", ...)` calls `t.Setenv`,
  which panics in a parallel test.

## Pitfall check

`pitfall-check` ran on the merge, store query and DSL executor changes of this task. No issues: hash
inputs stay on v1 `json.Marshal` and are canonicalized (ARCH-48); no array was added to a hash
input (ARCH-47, DB-22); `cveColumns` and `scanCVERow` changed together and a test reads the new
columns (ARCH-25); the KEV dates are kept out of `material_hash` and re-check through
`match_inputs_hash` instead (the EPSS lesson of NOTIFY-2); tombstoning still follows the status
authority (FEED-22); no defer in loops, dynamic `IN`, JSONB upsert, index or migration comment
changes.

Note for the DSL task: `match_inputs_hash` re-checks a CVE when its KEV dates change. A rule
condition that compares a KEV date with the current time would change its match with no data change,
and nothing re-checks for that.

## Quality checks

- `go test ./internal/merge/ -count=1`: pass (whole package).
- `go test ./internal/testutil/ -count=1`, `./migrations/ -count=1`: pass.
- `go test ./internal/store/ -run 'TestExecuteDSLQuery|TestSearchCVEs|TestGetCVE|TestListCVEs|Check'`:
  pass.
- `go test ./internal/alert/ -run 'MatchInputs|Recheck|ProductCandidate|ProductMatch|StoredConditions|WatchlistCVE'`
  (the alert tests that seed the corpus or read match inputs): pass.
- `go build ./...`; `golangci-lint run` on merge, store, testutil and migrations: clean.
