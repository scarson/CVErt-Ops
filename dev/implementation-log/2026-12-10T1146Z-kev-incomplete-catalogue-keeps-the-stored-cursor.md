# KEV incomplete catalogue keeps the stored cursor

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`), second review round.

## Problem

When a JSON syntax error stopped the KEV stream, `parseKEV` returned the records read so far as a
successful parse, and `Fetch` stored a cursor with the served catalogue version and the current
`patch_version`. A retry that got the same catalogue intact then skipped it, so the records after
the error (including KEV field backfills) were not written until CISA published another version.
A body with no vulnerabilities array had the same effect.

## Decision

The partial records are still returned and merged, so ingestion makes progress if CISA serves a
broken file for a while. What changes is the cursor: the run is not recorded as having read the
catalogue. Returning a fetch error was not needed. `internal/ingest/handler.go` persists
`result.NextCursor` as given on a successful page and stops on `LastPage`, so returning the stored
cursor with `LastPage: true` keeps the stored state and ends the run without looping. With no stored
cursor, the zero `Cursor` is returned and marshals to an empty catalog version, which never matches.

## What changed

`internal/feed/kev/adapter.go`: `parseKEV` returns `(patches, next Cursor, err)` instead of the
catalogue version and release date. `next` records the served catalogue and `patchVersion` only
when the vulnerabilities array was read to its closing `]` (the new `arrayRead` flag). On the
syntax-error path, and when the feed has no complete array (logged as a warning), `next` is the
stored cursor. `Fetch` marshals `next` as `NextCursor`. Doc comments describe both cases.

## Tests

Both new tests failed before the change and pass after it.

- `TestParseKEV_IncompleteParseKeepsStoredCursor`: a syntax-broken body with an earlier stored
  cursor, the same body with no stored cursor, and a body with no vulnerabilities array each return
  the records read before the break and the stored cursor unchanged, and log a warning.
- `TestFetch_RetryAfterSyntaxErrorEmitsCatalog`: the first fetch gets the catalogue with a syntax
  error in its second record, returns the first record, keeps the stored cursor (earlier catalogue
  version) and sets `LastPage`. A retry with that cursor gets the intact catalogue at the same
  version, emits both records and returns the served version and `patchVersion`.
- The existing `parseKEV` tests read `next.CatalogVersion` and `next.DateReleased`.

## Quality checks

- `go test ./internal/feed/kev/ -count=1` passes.
- `go test ./migrations/ -count=1 -run TestCveKevFields` passes (it runs the KEV adapter).
- `go build ./...` and `golangci-lint run --allow-parallel-runners ./internal/feed/kev/...` are
  clean.
