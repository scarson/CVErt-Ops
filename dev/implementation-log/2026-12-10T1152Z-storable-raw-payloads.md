# Raw payloads stored in a form Postgres jsonb accepts

**Branch:** `fix/storable-raw-payloads`

## What was built

`merge.Ingest` passes every raw payload through `feed.StorableJSON` before it inserts into `cve_raw_payloads`. A payload that is not JSON is skipped and the merge goes on. The raw payload is kept for audit and debugging only.

Before the change, the MITRE, OSV and Red Hat adapters stored the upstream bytes from `io.ReadAll` as the raw payload, and the ingest API stored a caller's `raw_payload` as sent. Go's JSON decoder accepts three kinds of text that `jsonb` rejects:

- an escaped U+0000 (SQLSTATE 22P05)
- invalid UTF-8 (22021)
- unpaired UTF-16 surrogate escapes (22P02)

One such string in any field, modeled or not, failed the merge and stopped the feed at that page. Merge removed literal 0 bytes only. In JSON text a NUL arrives as an escape, so that check did not see it.

`StorableJSON` was the generic adapter's helper, added in the vendor CSAF presets work (PR 285). It decodes with `UseNumber`, removes U+0000 from strings and keys, and re-encodes without HTML escaping. Invalid UTF-8 and unpaired surrogates become U+FFFD when decoded. It now lives in `internal/feed/util.go`. The generic adapter's own calls were removed, because merge applies the helper to every raw payload.

## Decisions

- **Fixed in merge, not in each adapter.** Every raw payload passes through merge step 3: all feeds, bulk import and the ingest API. Fixing it there covers the three named adapters, the ingest API, and any later adapter that keeps upstream bytes. GHSA, KEV, NVD and MSRC re-marshal decoded structs and were not affected.
- **Undecodable payload: skip, not fail.** Merge used to fail with 22P02 on a payload that is not JSON. The payload is optional audit data, and the patch's modeled fields are already valid, so failing the feed for it would trade CVE data for debugging data.

## Tests

- `internal/merge`: `TestIngest_UnstorableRawPayloadText` covers the four kinds of text: escaped NUL, invalid UTF-8, an unpaired surrogate, and reversed surrogates. Each failed first with its SQLSTATE and now stores the cleaned text. `TestIngest_UndecodableRawPayloadSkipsInsert` failed first with 22P02 and now passes with no row stored.
- `internal/feed`: `TestStorableJSON` checks NUL in values, keys and nested arrays, an escaped backslash before `u0000` that stays as text, invalid UTF-8, surrogates, number text and HTML characters. `TestStorableJSONReturnsNilForNonJSON` checks nil, empty and truncated input. In a break-test with NUL stripping disabled, the NUL case failed.
- `internal/feed/generic`: the raw-payload assertions in `TestDocumentPatches_RawPayloadHasNoNullCharacters` moved to `TestStorableJSON`. The rest became `TestDocumentPatches_DescriptionHasNoNullCharacters`. The generic merge tests for unstorable CSAF and JSON text still pass; they now go through merge's cleaning.
- `golangci-lint` on `internal/merge`, `internal/feed` and `internal/feed/generic`: 0 issues.

## Docs

`dev/implementation-pitfalls.md` DB-10 used to give a byte-level NUL strip as the fix for raw JSON payloads. It now explains the escape, the other two kinds of rejected text, and where they are fixed.
