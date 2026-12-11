# Red Hat affected release date in enrichment

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.2: Red Hat adapter)

## What was built

| Feature | Files | Description |
|---|---|---|
| Release date parsed and stored | `internal/feed/redhat/adapter.go` (`affectedRelease`, `buildVendorEnrichment`) | `affected_release[].release_date` from the Red Hat Security Data API is parsed and written to each `affected_release` entry of the Red Hat `cve_vendor_enrichment` JSON. Verdicts and `cve_affected_packages` do not change. |
| Golden fixture helper | `internal/feed/redhat/golden_test.go` (`fetchGolden`) | Runs one adapter Fetch against the captured list and detail pages. `TestFetch_GoldenFiles` and the release-date test share it. |

## Key implementation decisions

- **The stored value is the string Red Hat sends**, for example `2025-12-24T00:00:00Z` (RFC 3339, midnight UTC in every captured entry). It is not parsed or normalised in the adapter, as with the other enrichment strings. The fix-status assembly parses it when it reads the row.
- **No key when Red Hat sends no date.** Enrichment rows already stored have no `release_date`, and they keep that shape until Red Hat re-sends the CVE (no re-ingest is forced). Leaving the key out for a missing date, instead of writing an empty string, gives readers one form for "no date" in every row.

## Quality checks

- **Tests:** `go test ./internal/feed/redhat/ -count=1` (whole package, no database) passes. The new tests are `TestFetch_GoldenFiles_RedHatReleaseDate` (every `affected_release` entry of the two captured CVEs that carry dates has one, and three named advisories have the exact fixture value) and `TestDetailToPatch_RedHatReleaseDate` (an inline detail with one dated and one undated entry: the date is passed through and the undated entry has no key).
- **Red run:** before the change both tests failed on an empty `release_date`.
- **golangci-lint** (`./internal/feed/redhat/...`): 0 issues.
