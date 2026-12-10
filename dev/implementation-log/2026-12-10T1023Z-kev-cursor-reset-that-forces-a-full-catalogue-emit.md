# KEV cursor reset that forces a full catalogue emit

Task 1 of `dev/plans/2026-12-10-kev-first-class-fields-plan.md` (CISA KEV ransomware use, date added
and due date as CVE columns). The plan backfills the new columns by making the next KEV run re-emit
the whole catalogue, so the new patch fields reach `cve_sources.normalized_json` and every KEV CVE is
re-merged through the normal pipeline. This entry records which stored value forces that.

## Finding

- The KEV adapter's cursor is `kev.Cursor` (`internal/feed/kev/adapter.go`):
  `{"catalog_version": "...", "date_released": "..."}`, stored in `feed_sync_state.cursor_json`
  under `feed_name = 'kev'` (`kev.SourceName`).
- `parseKEV` skips the `vulnerabilities` array only when the incoming `catalogVersion` equals the
  stored `catalog_version`. An empty stored version never equals CISA's version string, so every
  record is emitted.
- `internal/ingest/handler.go` passes `state.CursorJSON` to `Fetch` unchanged; a missing key
  unmarshals to `Cursor{CatalogVersion: ""}`.
- So the migration removes the key: `UPDATE feed_sync_state SET cursor_json = cursor_json -
  'catalog_version' WHERE feed_name = 'kev'`. `date_released` is informational and is kept. A
  database that has never run KEV has no row, and the statement changes nothing.

## Why the re-emit reaches `cves`

`merge.Ingest` upserts the `cve_sources` row (with an `IS DISTINCT FROM` guard on
`normalized_json`) and then recomputes the canonical row from all source rows on every call, so a
re-emitted patch that now carries the KEV fields changes the source row and the canonical row. No SQL
backfill of `cves` is needed, and one would be undone by the next merge.

## Quality checks

Investigation only; no code changed.
