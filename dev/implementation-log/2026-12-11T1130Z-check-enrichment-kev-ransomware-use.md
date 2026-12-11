# Version check enrichment reads KEV ransomware use

> **Date:** 2026-12-11
> **Branch:** `feat/version-check-exploitation-tiers`
> **Plan:** `dev/plans/2026-12-10-version-check-exploitation-tiers-plan.md` (task 2: the store reads `kev_ransomware_use` into the check's enrichment)

## What was built

| Change | Where |
|---|---|
| `checkEnrichmentSQL` selects `cves.kev_ransomware_use`, and `(*checkRead).enrichment` scans it into `CVEEnrichment.KEVRansomwareUse`. The column is `bool NOT NULL DEFAULT false` (migration 000066), so it scans into a plain bool. | `internal/store/check.go` |
| `TestReadCheckCandidates_EnrichmentFromCorpus` reads `kev_ransomware_use` into its expected enrichment, so its full-struct comparison covers the field. | `internal/store/check_test.go` |
| `TestReadCheckCandidates_KEVRansomwareUseFromCorpus`: finds a `SeedCorpus` CVE that is in KEV with ransomware use and has a package row (CVE-2017-5638 in the golden data), reads it through the check by that package key, and asserts `InCISAKEV` and `KEVRansomwareUse` are true. | `internal/store/check_test.go` |

## Decisions

- The new test queries for any qualifying seeded CVE rather than naming one, so a change to the golden corpus does not silently break it. It fails at setup if the corpus has none.
- `TestReadCheckCandidates_StatusEnrichmentAndFeeds` is unchanged: its fixtures set no ransomware use, so the literal structs' zero `KEVRansomwareUse` is the correct expectation.

## Gotchas

- The first run hung for 10 minutes in testcontainers' Docker ping while the Docker engine was not answering. It passed after Docker Desktop was restarted. The failure was in the environment, not the code.

## Quality checks

- Before the change: `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` failed with `KEVRansomwareUse:false` for CVE-2017-5638.
- `go test ./internal/store/ -count=1 -run TestReadCheckCandidates`: 24 tests pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
