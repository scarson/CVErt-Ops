# epss_score_date is the last completed EPSS run's score date

## What was built

Documentation of `exploit_data.epss_score_date` (API doc, `check.ExploitData` comment, PLAN.md §16) now says it is the score date of the last completed EPSS run, and that some stored scores can come from a later model run while a run is in progress or after one stops partway. `openapi.json` and `web/src/lib/api/schema.d.ts` regenerated.

## Gotchas

From codex review round 1 of PR 289 (should-fix). The EPSS adapter commits scores in batches (`internal/feed/epss/adapter.go`, one transaction per batch), and the EPSS job writes the cursor, which holds the score date, only when the whole run succeeds (`internal/ingest/epss.go`). The field described "the model run the stored scores come from", which is not true during or after a partial run. No behaviour changes: a partial run leaves the cursor and `last_success_at` alone, so `stale` still reports the feed-level state.

## Quality checks

`TestOpenAPISpec` and `TestCheckResponseTypesMatchResults` pass after regeneration; `go vet ./internal/check/` clean.
