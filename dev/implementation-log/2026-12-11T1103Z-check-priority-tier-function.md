# Version check exploitation priority tier function

> **Date:** 2026-12-11
> **Branch:** `feat/version-check-exploitation-tiers`
> **Plan:** `dev/plans/2026-12-10-version-check-exploitation-tiers-plan.md` (task 1: the pure tier function; the store, evaluation and sort wiring follow in later tasks)

## What was built

| Change | Where |
|---|---|
| Tier constants `PriorityKEVRansomware`, `PriorityKEV`, `PriorityEPSSHigh`, `PriorityOther` and `DefaultEPSSThreshold = 0.1`. | `internal/check/priority.go` |
| `advisoryPriority(verdict, cveIDs, enrichment, epssThreshold) *string`: nil unless the verdict is `affected`; otherwise `kev_ransomware` when one CVE row is in KEV with ransomware use, `kev` when any CVE row is in KEV, `epss_high` when the highest EPSS score is at or above the threshold, else `other`. KEV and the highest EPSS come from `exploitData`. | `internal/check/priority.go` |
| `priorityRank(*string) int` (0 for `kev_ransomware` through 3 for `other`, 4 for nil) and `itemPriority(tiers ...*string) *string` (highest tier, nil when none). | `internal/check/priority.go` |
| `CVEEnrichment.KEVRansomwareUse`; the store does not fill it yet. | `internal/check/advisory.go` |

## Decisions

- Every returned tier is a fresh `*string` (Go 1.26 `new(expr)`), so a caller that changes one result cannot change another; `itemPriority` also copies instead of returning an advisory's pointer.
- Ransomware use counts only on a CVE row that is also in KEV. A ransomware flag on one CVE and KEV on another gives `kev`.
- `itemPriority` takes tiers, not advisories, so it does not depend on the `Advisory.Priority` field that a later task adds.

## Gotchas

- None.

## Quality checks

- `go test ./internal/check/ -count=1 -run Priority`: 6 tests, 27 with subtests, pass. Before the implementation they failed on assertions (stubs returning nil and 0).
- `go test ./internal/check/ -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/check/...`: 0 issues.
