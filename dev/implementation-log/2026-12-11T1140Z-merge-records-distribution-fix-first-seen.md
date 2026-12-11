# Merge records distribution fix first seen

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.1: recording when a fix was first seen)

## What was built

| Feature | Files | Description |
|---|---|---|
| First-seen insert | `internal/merge/pipeline.go` (`canonicalize`, `fixFirstSeenParams`) | After the affected-package rows are written, the merge records every stored range whose ecosystem is a distribution release (`ecosystem.IsDistro`) and that has a fixed version, in one `InsertCVEFixFirstSeen` statement per CVE, inside the merge's transaction and advisory lock. No statement is sent when the CVE has no distribution fix. |
| Late-binding move | `internal/merge/pipeline.go` (`moveFixFirstSeen`, called from `migrateCVEPK`) | Before the rename or the collision path takes the old ID out of `cves`, the old ID's `cve_fix_first_seen` rows are inserted under the new ID and then deleted. On a `(cve_id, fix_key)` conflict the earlier sighting is kept, with its package name spelling; NULL (stored before tracking began) counts as earliest. |
| Test helper | `internal/testutil/seedcorpus.go` (`GoldenAdvisory`) | Returns the patch an adapter builds for one golden advisory, by source ID. `GoldenPatch` keys on the CVE ID, and OSV has several advisories per CVE. Both look up the feed in one table and share `goldenPatchWhere`, so each supports nvd, mitre, kev and osv. |

## Key implementation decisions

- **The insert covers the ranges actually stored.** A range whose package name is too long to index (`maxIndexedPackageNameBytes`) is left out of `cve_affected_packages`, so it is left out of the first-seen rows too. The rows then match the migration's seed, which reads `cve_affected_packages`.
- **`fixFirstSeenParams` builds the three parallel arrays from one slice**, so unequal lengths cannot reach the query. It is a pure function with a unit test.
- **Withdrawn advisories need no extra filter.** `collapseSources` drops withdrawn rows of a source that has a live one, and `unionPackages` skips a patch that is withdrawn, so the resolved packages never hold a withdrawn advisory's ranges. A test confirms it, both when the withdrawn advisory is the CVE's only row and when a live advisory sits beside it.
- **The move covers the rename and collision paths.** These are the two paths in which an advisory is the old ID's only source and the whole record follows it. The rename path changes the `cves` key, which the foreign key (no `ON UPDATE CASCADE`) refuses while rows still name the old ID. The collision path deletes the old `cves` row, whose cascade dropped the old rows. `moveFixFirstSeen` runs in `migrateCVEPK` before either path. In the rename path no conflict is possible; the shared statement handles both.
- **A partial move re-dates.** When the old ID keeps other sources (`bindAdvisoryToCVE`), only the advisory's `cve_sources` row moves. Its fixes that the new ID does not hold yet are recorded there with that merge's time, which is later than the first sighting, never earlier. First-seen rows carry no source, so the old ID's rows cannot be attributed to the moved advisory. The old ID keeps its rows. A comment at that branch says so, and the pull request lists it as a follow-up.
- **The move is an `INSERT ... SELECT ... ON CONFLICT DO UPDATE` and a `DELETE`.** Conflicts are detected on `fix_key` through the primary key. The insert can name the new ID before its `cves` row exists because the foreign key is deferred.

## Gotchas discovered

- **The OSV distribution records (`DEBIAN-CVE-*`, `UBUNTU-CVE-*`, `ALPINE-CVE-*`) are stored under their own IDs, not under the CVE.** They name the CVE in `upstream`, which the OSV adapter does not read; only `aliases` binds a record to a CVE. Their first-seen rows are therefore keyed on the record's ID. `internal/check/advisory.go` (`CVEIDsFor`) maps these prefixes to the CVE when reading. The tests that need a distribution advisory beside other advisories of one CVE file the golden record under `CVE-2021-42771`, as an alias would.

## Measurements

- **Merge cost.** `go test ./internal/testutil/ -run '^TestSeedCorpus$' -count=6 -v`, which merges every golden fixture of every feed (about 330 OSV distribution fixed events among them). The first run of each binary includes container start-up and is left out. Before the insert was wired in: 11.97, 12.09, 11.99, 12.01, 12.05 s (mean 12.02 s). After: 12.65, 12.36, 12.10, 12.33, 12.30 s (mean 12.35 s). The difference is +0.33 s, +2.7%, under the plan's 10% limit. The insert is one statement per CVE with distribution fixes, beside a loop that already sends one `InsertAffectedPackage` statement per range.
- **Volume.** One row per distinct (CVE or record ID, distribution ecosystem, folded package name, fixed version); ranges that differ only in their introduced version share a row. Red Hat's OSV data holds hundreds of thousands of fixed ranges, so the table can reach roughly 300,000 to 1,000,000 rows. A row is about 170 bytes of heap (a 24-byte header, an ID of about 20 bytes, an ecosystem such as `Red Hat:enterprise_linux:9::baseos` of about 35, a package name of about 15, a fixed version of about 25, an 8-byte timestamp and a 33-byte key) and about 70 bytes of primary key entry, so about 70 to 240 MB in all. No kept database was read for this estimate.

## Quality checks

- **Tests:** `go test ./internal/merge/ -count=1` (whole package) passes. The new tests are `TestFixFirstSeenParams` (2 subtests) and `TestIngest_DistroFixRecordsFirstSeen`, `TestIngest_RemergeKeepsFixFirstSeen`, `TestIngest_WithdrawnAdvisoryRecordsNoFix`, `TestIngest_LongDistroFixedVersionIsRecorded` (3,200-byte fixed version), `TestIngest_RenameMovesFixFirstSeen` and `TestIngest_CollisionMovesFixFirstSeenKeepingEarliest`. `TestSeedCorpus` passes six times.
- **Red runs:** before the insert, every new test failed on a missing row. With the insert and without the move, the rename test failed with the `cve_fix_first_seen_cve_id_fkey` violation and the collision test lost the old ID's rows.
- **Break tests:** dropping `EXCLUDED.first_seen_at IS NULL OR` from the move fails the collision test on the fix whose old sighting is NULL. Dropping `cve_fix_first_seen.first_seen_at IS NOT NULL` fails it on the fix that is NULL under both IDs with different spellings (`Both-Null` old, `both-null` target), which must keep the target's spelling. Building the insert from every resolved range instead of the stored ones fails `TestIngest_LongPackageNameIsLeftOut`, which holds a `Debian:12` range whose package name is too long to index.
- **golangci-lint** (`./internal/merge/... ./internal/testutil/...`): 0 issues.
