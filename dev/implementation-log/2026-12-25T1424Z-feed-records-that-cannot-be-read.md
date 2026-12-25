# Feed records that cannot be read

## What was built

- `feed.UnreadableRecords` and `FetchResult.Unreadable`: an adapter counts each record that it cannot read, or that names no usable ID, and logs up to 11 a page. The feed handler counts them with the records that the merge refuses: one limit of 10, one rule for small runs, one cursor return. The summary says "cannot be read", the metric has `reason="unreadable"`, and the alert `FeedRecordsLeftOut` covers both reasons.
- `FetchResult.Incomplete`: a page that turns into malformed JSON. The handler stores the records before the break, then fails the run at the cursor that reads the page again.
- `feed.DecodeRecord`, `feed.CheckCVEID` and `feed.WithoutValues`, which all adapters share.
- Every adapter was read for places that pass over data. What each does is in PLAN.md §3.3, "Records that cannot be read".
- Custom CSAF feeds check CVE IDs. A value that is no CVE ID gives no CVE and is reported as a custom JSON feed's is (`reason="malformed_id"`).
- A source without the place where its records are fails the run: a ZIP archive without record entries, an EPSS file without rows, a KEV feed without a complete array, a custom JSON feed whose first page has nothing at the root path, a CSAF index with no usable entry, an OSV bucket without any of more than 10 changed advisories.

## Decisions and gotchas

- `encoding/json` reads the whole element before it returns a type error, whatever the error is about, so the next element can be read. A test for each adapter puts such a record in the middle of a page. After malformed JSON nothing can be read, because each later call returns the same error.
- A type error quotes a number in full, however long. `WithoutValues` gives the kind, the field and the Go type. The field name is safe: only names that a struct declares get that far.
- NVD and GHSA returned the records before malformed JSON as a whole page, and the cursor passed the rest. KEV kept its cursor, but the run was a success each time.
- The NVD adapter walks past windows without records. A window whose records are all unreadable, or whose page breaks off, is returned.
- A MITRE record whose `dateUpdated` cannot be read has nothing that shows it unchanged, so each walk selects it, and counts it when the rest cannot be read either.
- MSRC publishes advisories about no CVE with an ID such as `ADV260001` in the `cve` field. They stay stored under that ID.
- A malformed CVE ID in a custom CSAF feed does not count towards the limit, as in a custom JSON feed. An index feed reports it when it reads new content in the document. Counted on each visit, it would repeat for as long as the document exists.
- A CSAF vulnerability with a malformed ID is still a flaw that the document's summary describes, so the summary does not become the description of the document's only CVE.
- An index with some unusable entries keeps its warning. The index is read again for each page, so entries that count towards the limit would stop the feed for good.
- The first page of a custom JSON feed must have the root path. Later pages may lack it, because some sources end that way.
- EPSS keeps `reason="refused"` for all its rows: one count holds rows that the adapter and the database leave out.

## Quality checks

- `internal/ingest/unreadable_records_test.go` runs nine sources (OSV's first walk and its changed advisories are two of them) through the real adapter, handler and merge against PostgreSQL: one bad record of each kind in the middle of a page, 11 bad ones, malformed JSON, and the run after the repair of each.
- Real data, read with the adapters: all 453,978 records of the MITRE archive and all 2,774,447 of the OSV archive are readable. 1,867 KEV records, 4,000 Red Hat list entries and 170 random MSRC documents, checked by script for their IDs, have none that would count.
- 52 deliberate breaks, each caught by a test. Two were first missed and led to tests: a Red Hat list entry without an ID when the adapter checks that the API still serves records, and the summary of a CSAF document that names a malformed ID.
- `internal/ingest`, `internal/feed/...`, `internal/metrics` and `internal/testutil` pass in full. Golden tests are unchanged. `go vet`, `go build` and `golangci-lint` report nothing.
