# Fix status pitfall check fixes

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fixes for the findings of a pitfall check of the branch

## What was built

| Change | File | Description |
|---|---|---|
| Red Hat `release_date` parsing | `internal/fixstatus/assemble.go` | `addRedHat` parses `affected_release[].release_date` with `feed.ParseTimePtr` (every feed layout, result in UTC) instead of `time.Parse(time.RFC3339, ...)` (implementation-pitfalls FEED-3, multi-layout feed timestamps). A date-only value such as `2025-12-24` now dates the fix as `distribution_advisory`, and an offset timestamp is returned in UTC. Two unit cases in `assemble_test.go`. |
| Incompressible long fixed version | `internal/store/cve_fix_first_seen_test.go`, `internal/testutil/randomtext.go` | The over-the-limit fixed version is 4,096 random Cyrillic characters from `testutil.RandomText` instead of `strings.Repeat("1.", 2000)` (implementation-pitfalls DB-26, long values in btree-indexed columns). The helper moved from the merge tests to `internal/testutil` so both packages share it; `dev/testing-pitfalls.md` names it. |
| Source-name pin | `internal/store/fix_status_test.go`, `internal/store/export_test.go` | `TestFixStatusSourceNames_MatchTheMerge` compares the store's copies of the OSV and Red Hat source names (exported to the test package through `export_test.go`) and `fixstatus.SourceOSV` / `SourceRedHat` with `merge.SourceOSV` / `merge.SourceRedHat`. |
| Application-role move of first-seen rows | `internal/merge/fix_first_seen_integration_test.go` | `TestIngest_CollisionMovesFixFirstSeen_AsAppRole` runs a CVE ID collision through `merge.Ingest` with `AppStore` (cvert_ops_app) and checks the rows moved, the earlier sighting won the conflict, and the old ID has no rows. |
| Transaction helper list | `CLAUDE.md` | `withOrgSnapshotTx` added to the transaction helper list, matching DB-17 in `dev/implementation-pitfalls.md`. |

## Key decisions

- **The source-name pin lives in `internal/store`'s external test package.** It can import merge, store and fixstatus, and `export_test.go` already exposes store internals to it, so the store constants stay unexported. The `'osv', 'redhat'` literal in the `ListFixStatusSources` query is not compared as text: the existing `FixStatusInput` integration tests store rows under the merge's names and fail when the literal differs (break-test below).
- **The app-role test is a collision, not a rename.** The collision runs every statement of `moveFixFirstSeen`, including the `ON CONFLICT DO UPDATE`, which needs UPDATE on `cve_fix_first_seen`. `TestIngest_AliasPromotion_AsAppRole` already runs a rename and a collision as the app role, but its npm package records no distribution fix, so the move had no rows.

## Gotchas discovered

- **Random text still compresses.** In a btree text index on PostgreSQL 18, 2,000 random characters from `'а'` with span 32 (4,000 bytes) compressed below the 2,704-byte limit; 4,096 gave a 4,992-byte index row; 3,200 random ASCII letters gave 3,216 bytes; `strings.Repeat("1.", 2000)` fit. A long-value test needs enough random text, not only random text. The `RandomText` comment and `dev/testing-pitfalls.md` record the numbers.
- **`TestIngest_LongDistroFixedVersionIsRecorded` uses 3,200 random ASCII letters**, which measured 3,216 bytes in an index row: over the limit, by about 500 bytes. Left as it is.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/store/ -count=1 -timeout=600s -run 'CVEFixFirstSeen|FixStatus'`: 7 tests pass.
- `go test ./internal/merge/ -count=1 -timeout=600s -run 'FixFirstSeen|AliasPromotion_AsAppRole|Long'`: 13 tests pass.
- Break-tests, each reverted: changing `fixstatus.SourceRedHat` failed the pin test; changing the Red Hat literal in the generated `ListFixStatusSources` query failed `TestFixStatusInput_WithdrawnRedHatRowDropsEnrichment`; revoking UPDATE on `cve_fix_first_seen` from cvert_ops_app failed the app-role test with `permission denied for table cve_fix_first_seen`.
- `golangci-lint run --allow-parallel-runners` on `internal/fixstatus`, `internal/store`, `internal/merge`, `internal/testutil`: 0 issues.
