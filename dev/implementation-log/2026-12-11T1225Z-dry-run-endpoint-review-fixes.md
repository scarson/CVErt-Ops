# Dry-run endpoint review fixes: bounded 422 details, whole-second since, cancelled-request logging

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 5 review fixes). Also covers commit 0fff79e3, which renamed the dry-run tests' JSON comparison helper to `sameJSON` and had no entry of its own.

## What was built

| Change | Where |
|---|---|
| The unsaved dry-run reports at most `maxMalformedWatchlistDetails` (10) malformed watchlist IDs, the first by index, at `body.watchlist_ids[i]`. Before, a large body of bad IDs produced one detail per ID, about 25 MB of response for a 1 MiB request. | `internal/api/alert_rules.go` |
| `alert.lookbackSince` drops fractional seconds, so the query's `date_published >= since` bound, the Go window and the RFC 3339 `since` the API reports are one value. The window can start up to a second earlier than `now − days × 24 h`. | `internal/alert/lookback.go`, `internal/alert/lookback_test.go` |
| `writeDryRunFailure` logs at Info ("dry-run ended: the request was cancelled") when the request's context has ended, and at Error otherwise; the answer is still 500. | `internal/api/alert_rules.go`, `internal/api/dry_run_failure_test.go` |
| `maxConcurrentDryRuns` and `dryRunSem` comments say the bound is server-wide only; per org only the request-rate limiter applies. | `internal/api/alert_rules.go`, `internal/api/server.go` |
| `lookback_days` is documented nullable (`integer` or `null`) in both request schemas, as the handlers accept `null` as no look-back; the unsaved endpoint's null case is now tested too. The `since` docs say whole seconds; the unsaved description says at most 10 malformed-ID errors. `openapi.json` and `schema.d.ts` regenerated. | `internal/api/alert_rules.go`, `internal/api/openapi_spec.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` |
| Test robustness: `TestDryRunUnsaved_Refused` runs each case as a subtest; `TestDryRunUnsaved_MatchesSavedRule` stops if either look-back is missing; `TestDryRun_ConcurrencyLimit` explains why the slot is released before the client reads the response. | `internal/api/alert_rules_dry_run_unsaved_test.go` |
| PLAN.md §10.6 lists the unsaved endpoint's checks in order with their locations, and states that `since` drops fractional seconds. | `PLAN.md` |

## Decisions

- The API test's lower bound on `since` still truncates `before − window` to the second: `since` is the truncated request time less the window, so it can be up to a second before `before − window`. The truncation is now the documented behaviour, not a workaround; a comment says so.
- No Debug/Info convention for cancelled requests exists in `internal/api`, so Info was used.

## Quality checks

- Red first: `TestLookbackSince` returned `2026-09-11T00:00:01.5Z` for the fractional case; `TestWriteDryRunFailure/client_went_away` logged at ERROR. The 10-detail cap was written before its test ran; a break test with the constant at 1000 made `TestDryRunUnsaved_Refused/many_malformed_watchlist_IDs` fail, and it passes at 10.
- `go test ./internal/alert/ -count=1 -run 'Lookback|DryRun'`: pass (50.7 s).
- `go test ./internal/api/ -count=1 -run 'DryRun|KeyScope|OpenAPI'`: 35 top-level tests pass. `TestResponseEncoding` passes.
- `GENERATE_OPENAPI=1 go test ./internal/api/ -run '^TestOpenAPISpec$'`, then the OpenAPI tests without it: pass. `npm run generate-api`, `type-check`, `lint` (0 warnings, 0 errors), `test:unit -- --run` (565 tests): pass.
- `go build ./...`; `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/alert/... ./internal/store/...`: 0 issues.
