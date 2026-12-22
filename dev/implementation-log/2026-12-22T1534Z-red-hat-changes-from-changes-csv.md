# Red Hat feed: changed CVEs found in changes.csv

> **Date:** 2026-12-22
> **Commits:** `16735f8e`.. on `claude/redhat-change-discovery`

## What was built

| Feature | Files | Description |
|---|---|---|
| Change discovery | `internal/feed/redhat/changes.go`, `adapter.go` | After the first walk, each run reads the VEX directory's `changes.csv` and fetches from the Security Data API the CVEs changed since the cursor |
| Fixtures | `internal/feed/redhat/testdata/golden/changes.csv`, `internal/testutil` | Five real rows, served by the Red Hat golden server; `NewRedHatFixtureClient` covers the adapter's two hosts |
| Research and plan | `dev/research-findings/redhat.md`, `PLAN.md` §3 | `after` and `before` filter on `public_date`; format and behaviour of `changes.csv` and `deletions.csv` as measured |

## Key implementation decisions

- **The next pass's start is fixed when a walk or pass begins, and kept in the cursor.** Taken at the end instead, a row that appeared late during a long pass, with a time behind the cursor, would never be read.
- **48 hours of overlap.** The API was more than three hours behind the VEX files when measured, so a CVE fetched soon after its change can come back stale or as a 404. Later passes fetch it again.
- **A cursor with no position in the file starts the walk again.** That covers a cleared cursor and one written with an `after` date by the same rule, and a stored CVE that went stale is refreshed by the walk.
- **`changes.csv` is downloaded once per run**, not once per page of 100.
- **A page of only 404s is passed over inside one Fetch**, because the ingest handler ends a run at a page with no patches. The longest run of such CVEs in the real file is 269. One Fetch passes over at most 500: a job lasts 10 minutes, about 1,200 requests, so a longer run would end every job at the same position.
- **A 404 for everything fails the run.** A pass that asked for at least 100 CVEs and got no record keeps its position. A cursor that names a CVE shows that the pass has already got a record, so no counter is stored; from then on, 100 or more 404s with no record make the adapter ask for the CVEs on list page 1, and fail if none is held. The walk fails at a full list page with no record, and at an empty page 1, which would otherwise finish the walk with no data.
- **A detail with no `name` fails the page.** Merged, it would be stored under an empty CVE ID.
- **An unreadable row fails the run, and the error quotes the row**, because the file changes too often for a row number alone to identify it.

## Gotchas discovered

- The Security Data API has no modification filter and no modification field.
- 10,462 of the 83,116 CVEs with a VEX file are not in the API. Some of them have affected products, for example CVE-2026-155199.
- Every merge inserts a `cve_raw_payloads` row, changed or not (kept 90 days by default). Nothing else about an unchanged CVE is altered: `TestFeedHandler_RedHatUnchangedCVEReadAgainKeepsItsRow`.
- A feed run that ends at a page with no patches counts as a success, so a pass that stops inside a long run of 404s continues at the feed's next interval, not at once.
- `changes.csv` ignores `Range`; `deletions.csv` accepts it.

## Quality checks

- **go build ./...:** clean
- **golangci-lint** (changed packages): 0 issues
- **Tests:** `internal/feed/redhat`, `internal/ingest` and `internal/testutil/...` pass in full. The full suite was not run here
