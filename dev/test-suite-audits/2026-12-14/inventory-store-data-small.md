# Inventory: `migrations`, `internal/dbutil`, `internal/version`, `internal/ecosystem`, `internal/fixstatus`, `dev/cmd/capture-feeds`

Area `store-data`. Audited commit `origin/dev` at `36c52358`. Commands run from the repository root. Finding IDs use the area prefix `SD` and are numbered across the area's inventory files.

## 1. Shape

Command for the per-package row: `p=<dir>; ls $p/*_test.go | wc -l; grep -hcE '^func Test' $p/*_test.go | awk '{s+=$1}END{print s}'`, and the same `grep -hc` with `t.Parallel()`, `NewTestDB(`, `time.Sleep`, `httptest.New`, `t.Setenv`; testify files: `grep -l stretchr $p/*_test.go | wc -l`. Top-level tests from `go test -list`: lines before the package's `ok` line in `baseline/go-test-list.txt`.

| Package | Test files | Top-level tests (`go test -list`) | `t.Parallel` calls | `NewTestDB` | Sleeps | `httptest` | `t.Setenv` | Assertions |
|---|---|---|---|---|---|---|---|---|
| `migrations` | 11 | 13 (14 `func Test`, incl. `TestMain`) | 13 | 10 | 0 | 1 (`cve_kev_fields_backfill_test.go:63`) | 0 | stdlib |
| `internal/dbutil` | 1 | 3 | 7 | 0 | 0 | 0 | 0 | stdlib |
| `internal/version` | 6 | 33 (32 tests and `FuzzCheck`, `check_test.go:457`) | 46 | 0 | 0 | 0 | 0 | stdlib |
| `internal/ecosystem` | 3 | 22 | 22 | 0 | 0 | 0 | 0 | stdlib |
| `internal/fixstatus` | 3 | 15 | 28 | 0 | 0 | 0 | 0 | stdlib |
| `dev/cmd/capture-feeds` | 1 | 4 | 0 | 0 | 0 | 4 | 0 | stdlib |

Serial tests: the four `capture-feeds` tests (`dev/cmd/capture-feeds/transport_test.go:16,76,113,144`) have no `t.Parallel`; each uses its own `httptest` server and temp directory, so nothing forces it. Every other package here is fully parallel.

### `migrations` tests

All 13 are parallel. 10 are DB-backed and make 11 clones (10 `NewTestDB` call sites; the one in `TestCveKevFieldsMigration_BackfillThroughKEVIngest` runs once in each of its two subtests); the other 3 are the pure `version_test.go` tests. None migrates from an empty database: the clone is at the latest version, and the down/up tests walk a few versions (`cve_kev_fields_backfill_test.go:217,238` to 65 and 66; `cve_fix_first_seen_test.go:115,130,154,174,178` between 68, 69 and latest; `encrypt_channel_signing_secrets_test.go:50,63,94,116` between 69, 70 and latest). The latest migration is 70 (`ls migrations/*.up.sql | wc -l`). `version_test.go` has three pure tests of `migrations.LatestVersion`.

`TestCveKevFieldsMigration_BackfillThroughKEVIngest` runs the KEV adapter through `ingest.HandlerWithFactory` twice per subtest and then merges `testutil.GoldenPatch(t, "mitre", ...)`, which decompresses and walks the whole MITRE golden archive to return one record (`internal/testutil/seedcorpus.go:131-135`). The KEV limiter (5 s, burst 1) is not hit: each run builds a new adapter.

## 2. Time

Wall-clock in the orchestrator's table (`per-package.tsv`, build included; serial baseline of the whole suite 965 s): migrations 13 s, dev/cmd/capture-feeds 24 s (1.9 s of it the test binary, the rest build), version 4 s, fixstatus 4 s, dbutil 2 s, ecosystem 2 s.

From the baseline logs through `test-timing-report` (reports under `runs/store-data/baseline-report/<package-slug>/`).

| Package | Elapsed | Cases | Where it goes |
|---|---|---|---|
| `migrations` | 7.82 s | 14 | All tests start at once and the DB-backed ones wait for the container: each takes 6.1 to 6.9 s, of which about 5 s is container start and template migration. The two `TestCveKevFieldsMigration_BackfillThroughKEVIngest` subtests are the longest (6.86 s, 6.85 s). The package is bound by container start; nothing here would shorten it. |
| `dev/cmd/capture-feeds` | 1.93 s | 4 | 0.33 s of serial tests; the rest is process start |
| `internal/version` | 0.93 s | 553 | `TestProductRangeBelow_NeverHidesAnAnswer` 0.29 s; everything else under 0.02 s |
| `internal/fixstatus` | 0.93 s | 141 | pure, parallel |
| `internal/dbutil` | 0.36 s | 6 | pure |
| `internal/ecosystem` | 0.33 s | 22 | pure |

## 3. Fakes and helpers

- `migrations/cve_kev_fields_backfill_test.go:58-69` `goldenKEVClient` serves the KEV golden catalogue like `fetchKEVGolden` in `internal/testutil/seedcorpus.go:250-268`. Duplicate of about 12 lines; the testutil one is unexported.
- `migrations/cve_kev_fields_backfill_test.go:135` `newMigrator` builds golang-migrate over `migrations.FS` like `migrateTemplate` in `internal/testutil/postgres.go:262` does for the template. It is used by three files here only; leaving it package-local is right, because `migrateTemplate` takes a connection string and migrates to the latest version.
- `migrations/alert_events_feed_seq_test.go:28` `runMigrationFile` applies one `.up.sql` by hand; used in this package only.

## 4. Tests that cannot fail

None found in the static pass.

## 5. Duplicates

`internal/dbutil/null_test.go:75` `TestNullString_vs_NullStringPtr_EmptyString` restates one case of each of the two tables above it; it documents the difference between the two functions on purpose. Not a deletion candidate.

## 6. Placement

None found.

## 7. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| SD-20 | consistency | at most about 0.05 s: four serial pure tests, one of which takes 0.28 of the 0.33 s | `dev/cmd/capture-feeds/transport_test.go:16,76,113,144` | Incidental only: add `t.Parallel()` if the file is changed for another reason | `dev/cmd/capture-feeds/transport_test.go` | Low: each test has its own server and temp directory (check before the change) |
| SD-21 | helper | about 12 duplicated lines | `migrations/cve_kev_fields_backfill_test.go:58-69` vs `internal/testutil/seedcorpus.go:250-268` | Use the shared golden fixture server if H-7 lands; otherwise leave | `migrations/cve_kev_fields_backfill_test.go` | Low |
| SD-22 | performance | not quantified (the subtest time also holds container start, migrations and two ingests), and inside the container wait: no package saving. `GoldenPatch(t, "mitre", ...)` walks the whole MITRE archive for one record, once per subtest | `migrations/cve_kev_fields_backfill_test.go:301` | Covered by H-1 (golden patches cached per binary) | none here | Low |

## 8. Proposed fix units

No unit here. SD-20 is incidental clean-up; SD-21 and SD-22 follow H-7 and H-1 and need no change here beyond adopting the helper when it lands.
