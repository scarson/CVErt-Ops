# Vendor CSAF feed presets

## What was built

| Change | Files | Description |
|---|---|---|
| CSAF document indexes | `internal/feed/generic/index.go`, `csaf_walk.go` | `format: csaf` feeds can list a vendor's documents with `csaf.index`: `changes_csv`, `rolie` (ROLIE JSON) or `rss` (link element and namespace configurable). The cursor holds a ledger per listed document: index time, ETag/Last-Modified and a content hash. |
| CSAF patch mapping | `internal/feed/generic/csaf_patches.go`, `internal/feed/csaf/parser.go` | Source ID `<tracking ID>:<CVE ID>`; repeated CVEs in one document become one patch; drafts skipped; documents without `tracking.id` rejected; raw payload keeps the published vulnerability objects with document URL and tracking ID. `csaf.Note.Kind` reads `category`, falling back to `type` (MSRC uses it too). |
| Presets | `internal/feed/generic/presets/*.yaml`, `presets.go` | Seven embedded configs: `oracle`, `paloalto`, `fortinet`, `siemens`, `schneider`, `hpe-aruba`, `cisa-ics`. `CVERTOPS_FEED_PRESETS` turns them on; `preset: <name>` in a feed file inherits one. `ResolveFeeds` serves serve, worker and `validate-feeds`, and rejects duplicate feed names. |
| CLI | `cmd/cvert-ops/feeds.go`, `validate.go` | One loader for both processes; `validate-feeds --list-presets`. |
| Generic adapter | `internal/feed/generic/adapter.go` | Sends the project User-Agent; CSAF index feeds follow only same-origin https redirects; offset pagination treats an empty page as the last. |

Design and vendor survey: `dev/plans/2026-12-10-vendor-csaf-feed-presets-design.md`.

## Key decisions

- **Presets of the generic adapter, not custom adapters.** Every vendor that publishes CSAF fits one of three index kinds. Vendors without a machine-readable list (F5, Juniper, Check Point, Citrix, Ivanti, Ubiquiti, Zyxel, Netgear, Extreme, Arista, SonicWall) and those with only RSS/OVAL/Atom without CSAF (AWS ALAS and bulletins, Oracle Linux ELSA, Google Cloud bulletins) are left out. Azure is covered by MSRC and OSV.
- **A ledger, not a high-water mark.** Vendors re-stamp indexes in bulk (Palo Alto: 541 of 570 rows on 2026-12-08), list late entries with equal or older times (CISA: 257 entries share one time), and RSS dates miss revisions (Fortinet). A `(time, URL)` cursor misses or repeats documents in each case.
- **The handler's empty-page stop is kept.** Relaxing it hung `TestFeedHandler_EmptyPageWithChangingCursor_EndsRun`, which pins the rule the NVD and MITRE adapters follow. The CSAF walker instead keeps visiting while its page is empty, for up to 90 seconds, then returns the page as the last of the run; the ledger keeps the visits.
- **No Cisco preset.** Cisco's CDN returns 403 to `CVErt-Ops/1.0 vulnerability intelligence platform` and 200 to Go's and curl's default agents. Sending a different agent to Cisco is left to Sam.

## Gotchas discovered

- Codex's design review found the shared-tracking-ID source ID problem (pitfall FEED-26) and the `notes[].category` field (FEED-27) before any code merged real data.
- HPE Aruba writes vulnerability text only in `details` notes.
- Palo Alto's documents are CSAF 2.1 but still use `scores[]`, so the 2.0 parser reads them.
- Oracle's RSS file moves from `/docs/tech/` to `/a/tech/docs/` by 301, and lists documents under both paths.
- Vendors serve `changes.csv` as `application/octet-stream` and CISA's ROLIE feed as `text/plain`; the index fetch does not check Content-Type.

## Review

Three `codex exec --yolo` rounds on the pull request, each finding reproduced by a test before its fix:

- Round 1: a draft published unchanged was never merged; document redirects could leave `document_prefix`; whole-index re-stamps before every run could starve the documents behind the leading ones (fixed with passes, ledger `p` and cursor `pass_id`); U+0000 in unmodeled fields failed the `jsonb` insert; ROLIE decoded every entry before the entry cap.
- Round 2: the prefix check compared escaped URLs, so `%2e%2e` passed; a split document was stranded when its index time rolled back; only empty pages were time-bounded.
- Round 3: invalid UTF-8 and unpaired surrogates in a raw payload still failed the insert. Raw payloads are now always decoded and encoded again. The JSON format's `raw_payload` mapping had the same defect before this change and is fixed with it.

Not fixed here: the MITRE, OSV and Red Hat adapters store upstream bytes as raw payloads (`io.ReadAll`), so the same text would fail their merges.

## Quality checks

- `go test ./internal/feed/generic/ ./internal/feed/csaf/ ./internal/feed/msrc/ ./cmd/cvert-ops/ ./internal/config/`: pass, including golden tests for all seven presets and a merge integration test.
- `CVERTOPS_LIVE_PRESETS=1 go test ./internal/feed/generic/ -run TestLive_`: all seven presets fetched and merged their first page from the vendors on 2026-12-10.
- `golangci-lint run` on the changed packages: 0 issues.
