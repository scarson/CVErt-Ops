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

- **Fixed in merge, not in each adapter.** Every raw payload passes through merge step 3: all feeds, bulk import and the ingest API. Fixing it there covers the three named adapters, the ingest API, and any later adapter that keeps upstream bytes. GHSA, KEV, NVD and MSRC re-marshal decoded structs for their raw payloads. That repairs invalid UTF-8 and unpaired surrogates, but the encoder writes a decoded U+0000 back as an escape, so a NUL in an unmodeled field (for example a KEV `shortDescription`) failed their merges too. This fix covers them as well.
- **Undecodable payload: skip, not fail.** Merge used to fail with 22P02 on a payload that is not JSON. The payload is optional audit data, and the patch's modeled fields are already valid, so failing the feed for it would trade CVE data for debugging data.

## Tests

- `internal/merge`: `TestIngest_UnstorableRawPayloadText` covers the four kinds of text: escaped NUL, invalid UTF-8, an unpaired surrogate, and reversed surrogates. Each failed first with its SQLSTATE and now stores the cleaned text. `TestIngest_UndecodableRawPayloadSkipsInsert` failed first with 22P02 and now passes with no row stored.
- `internal/feed`: `TestStorableJSON` checks NUL in values, keys and nested arrays, an escaped backslash before `u0000` that stays as text, invalid UTF-8, surrogates, number text and HTML characters. `TestStorableJSONReturnsNilForNonJSON` checks nil, empty and truncated input. In a break-test with NUL stripping disabled, the NUL case failed.
- `internal/feed/generic`: the raw-payload assertions in `TestDocumentPatches_RawPayloadHasNoNullCharacters` moved to `TestStorableJSON`. The rest became `TestDocumentPatches_DescriptionHasNoNullCharacters`. The generic merge tests for unstorable CSAF and JSON text still pass; they now go through merge's cleaning.
- `golangci-lint` on `internal/merge`, `internal/feed` and `internal/feed/generic`: 0 issues.

## Review round 1 (codex)

Five findings, all fixed with failing-first tests:

1. `cve_sources.normalized_json` could still hold text `jsonb` rejects. The JSON encoder writes U+0000 as an escape, so merge's byte-level strip missed it. Embedded raw JSON, such as OSV `affected[].ranges[].events`, also kept invalid UTF-8 and surrogate escapes, and Red Hat's vendor fix state could hold U+0000. Merge now passes the serialized patch and the vendor enrichment data through `StorableJSON`, and strips U+0000 from the vendor severity and fix state. Canonicalization re-reads `normalized_json`, so the derived columns get the cleaned values. Test: `TestIngest_UnstorableTextInNormalizedPatch` and `TestIngest_NullCharactersInUncleanedFields`.
2. Numbers beyond Postgres `numeric` limits failed the insert with 22003. `numericStorable` checks at most 131072 digits before the point and at most 16383 written after it. `TestIngest_RawPayloadNumberLimits` checks both sides of each limit against real Postgres, so the predicate matches the database rather than its documentation. `1.0e-16383` is rejected, which shows Postgres counts the written decimal places.
3. Keys that collided once U+0000 was removed kept a value that depended on map iteration order. Keys are now processed in sorted order, and the first one wins.
4. Data after the first JSON value was dropped silently. It now makes `StorableJSON` return nil.
5. Identifiers bypassed the cleaning. The generic adapter passed any non-empty mapped `cve_id` to merge, and one with invalid UTF-8 failed the merge's lookups (22021). It now trims the value and requires CVE format, as the ingest API already does. The ingest API now rejects a `source_name` holding U+0000 with 422, where before every patch failed in merge.

The generic merge tests now also check that the raw payload row is stored, so a dropped payload would fail them.

## Review round 2 (codex)

One finding, fixed. The exponent cap (131072) rejected numbers Postgres stores, such as `0e131073` and `0.01e131073`. Postgres's parser rejects only exponents above INT_MAX/2 and then checks the resulting digits. My first guess at that bound (exponents of INT_MAX/2 or more) was also wrong. A throwaway `postgres:18-alpine` container showed `0e1073741823` is accepted and `0e1073741824` is not. `TestIngest_RawPayloadNumberLimits` now also casts each case with `$1::text::jsonb`, so every expectation, stored or not, is checked against Postgres and not only against `numericStorable`.

## Review round 3 (codex)

Approved. Its differential probe of 5,778 number spellings matched Postgres 18 on every one. The one finding was in this log: it said GHSA, KEV, NVD and MSRC were not affected, which is wrong for U+0000. Corrected above.

## Docs

`dev/implementation-pitfalls.md` DB-10 used to give a byte-level NUL strip as the fix for raw JSON payloads. It now explains the escape, the other two kinds of rejected text, and where they are fixed.
