# KEV adapter emits ransomware use, date added and due date

> **Date:** 2026-12-10
> **Branch:** `claude/kev-first-class-fields-b85c7c`
> **Plan:** `dev/plans/2026-12-10-kev-first-class-fields-plan.md` (CISA KEV ransomware use, date
> added and due date as CVE columns), Task 3

## What was built

| Feature | Files | Description |
|---|---|---|
| Patch fields | `internal/feed/interface.go` | `CanonicalPatch` gains `KEVRansomwareUse *bool`, `KEVDateAdded *time.Time`, `KEVDueDate *time.Time` (JSON `kev_ransomware_use`, `kev_date_added`, `kev_due_date`, all `omitempty`), next to `InCISAKEV`. |
| KEV adapter | `internal/feed/kev/adapter.go` | `recordToPatch` sets `KEVRansomwareUse` on every patch (true only for `knownRansomwareCampaignUse == "Known"` after null-byte stripping) and both dates through `calendarDate`. The vendor enrichment JSON is unchanged; `ransomware_use` there reads the same variable. |
| Unit tests | `internal/feed/kev/adapter_test.go` | `TestRecordToPatch_KEVRansomwareUse` (Known, Unknown, empty, `Known\x00`), `TestRecordToPatch_KEVDates` (date-only, UTC timestamps, offset timestamps, malformed and empty values), `TestRecordToPatch_KEVFieldsLeaveEnrichmentUnchanged` (exact six enrichment keys), `TestCanonicalPatch_KEVFieldsJSONNames`. |
| Golden test | `internal/feed/kev/golden_test.go` | `TestFetch_GoldenFiles` checks all 10 fixture records: the 5 `Known` CVEs (CVE-2024-23897, CVE-2024-27198, CVE-2021-44228, CVE-2017-5638, CVE-2018-7600) have `KEVRansomwareUse` true, the rest false, and every patch has both dates equal to the fixture's dates at 00:00 UTC. |

## Key implementation decisions

- **`calendarDate` reduces any parsed value to 00:00 UTC of its UTC calendar date** —
  `feed.ParseTime` returns exactly 00:00 UTC for a `YYYY-MM-DD` string, which is what KEV sends,
  but for a timestamp it returns the instant (for example `2024-06-15T13:45:10Z` stays 13:45). The
  helper parses with `feed.ParseTimePtr`, so malformed values give nil as `dateAdded` does for
  `DatePublished`, then builds `time.Date(y, m, d, 0, 0, 0, 0, time.UTC)` from the UTC result. An
  offset timestamp therefore takes its UTC date (`2024-06-15T22:00:00-05:00` gives 2024-06-16),
  which keeps `KEVDateAdded` on the same date as `DatePublished`.
- **A bad date never drops the record** — each date field is nil on its own; the patch and the
  other date are still emitted.

## Gotchas discovered

- **No test outside `internal/feed` pins the serialised KEV patch** — `normalized_json` is
  written from `json.Marshal(patch)` in `internal/merge/pipeline.go`, so KEV source rows gain the
  three keys on their next ingest; no test compares those bytes, and no reflection test walks
  `CanonicalPatch` fields. `exhaustruct` covers only `net/http.Server`.

## Quality checks

- **go build ./...:** clean.
- **golangci-lint (`./internal/feed/...`):** 0 issues.
- **Tests:** the new tests first failed to compile (fields undefined), then failed with the
  fields declared but unset, then passed. `go test ./internal/feed/... -count=1`: all 11 packages
  pass.
