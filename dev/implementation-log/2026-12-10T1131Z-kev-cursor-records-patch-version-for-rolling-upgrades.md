# KEV cursor records patch version for rolling upgrades

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`).

## Problem

Migration 000066 backfills the KEV columns by removing `catalog_version` from the KEV feed cursor,
so the next KEV run emits the whole catalogue. During a rolling upgrade, a KEV job of the previous
binary can finish after the migration and store its cursor, catalog version included, over the
reset one, even when it fetched zero records. The upgraded adapter then skipped the unchanged
catalogue, and the columns stayed at their defaults until CISA published another catalogue version.

## What changed

- `internal/feed/kev/adapter.go`: `Cursor` gains `PatchVersion` (`patch_version`, omitted when
  zero), and the package constant `patchVersion = 1` names the version of the patch shape the
  adapter emits (1 is the first to carry the KEV fields; its comment says to raise it whenever the
  patch gains or changes a field). `Fetch` writes it into `NextCursor`. `parseKEV` takes the stored
  `Cursor` and skips the catalogue only when the catalog version matches and the stored patch
  version equals `patchVersion`. A cursor from the previous binary has no `patch_version`, so it
  forces a full emit whether or not it holds `catalog_version`. The `Fetch` doc comment no longer
  says `NextCursor` is always nil, which was false.
- `migrations/000066_cve_kev_fields.up.sql`: the cursor reset is kept; its comment adds that the
  adapter also re-emits on a cursor without its current patch version.
- `PLAN.md` Appendix A (`cves` note on the KEV columns) describes `patch_version`.

## Tests

Each new or changed test failed before the adapter change and passes after it.

- `internal/feed/kev/adapter_test.go`: `TestParseKEV_PatchVersionMismatchEmitsCatalog` (stored
  cursor with the matching catalog version and no patch version, or another patch version, emits
  the record with its KEV fields); `TestFetch_CursorWithoutPatchVersionEmitsCatalog` (the previous
  binary's raw cursor JSON emits both records and `NextCursor` carries the patch version);
  `TestFetch_Success` asserts `NextCursor.PatchVersion`; the short-circuit tests store the current
  patch version.
- `migrations/cve_kev_fields_backfill_test.go`: the wrapper adapter that stands in for the previous
  binary also drops `patch_version` from its cursor. After the up migration the test stores the
  previous binary's cursor (catalog version `2026.03.18`, no patch version) over the reset one, runs
  the upgraded KEV ingest, and asserts the columns are filled and the cursor carries a patch
  version. The step that showed the upgraded adapter skipping the previous binary's cursor is gone,
  since it no longer does.

## Quality checks

- `go test ./internal/feed/kev/ -count=1` passes.
- `go test ./migrations/ -count=1 -run TestCveKevFields` passes (2 tests).
- `go build ./...` and `golangci-lint run --allow-parallel-runners ./internal/feed/kev/... ./migrations/...`
  are clean.
