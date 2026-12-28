# Saved-rule dry-run accepts a look-back body and answers the look-back block

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 5, handlers and routes: the saved-rule endpoint's part)

## What was built

| Change | Where |
|---|---|
| `POST .../alert-rules/{id}/dry-run` takes an optional body `{"lookback_days": <int>}`. No body, or only JSON whitespace, or `{}`, or `"lookback_days": null` answers exactly as before, with no `lookback` member. `lookback_days` outside 1–365 answers 422 at `body.lookback_days`; an unknown member answers 422 at its location; malformed JSON answers 400. | `internal/api/alert_rules.go` (`dryRunHandler`, `dryRunOptionsBody`, `dryRunOptions`) |
| The response gains `lookback` (`omitzero`, absent when not requested): `days`, `since` (RFC 3339 UTC), `basis`, `partial` always; `total`, `per_week` (`week_start` as `YYYY-MM-DD`), `by_severity` (all six buckets), `in_cisa_kev`, `samples` only when not partial. Empty lists are written as `[]`. | `internal/api/alert_rules.go` (`dryRunLookback`, `dryRunResponseFrom`, `dryRunLookbackFrom`) |
| `decodeJSON` is split so a handler that has already read the body can decode it with the same strictness: `decodeJSONBytes` and `writeBodyDecodeFailure`. Behaviour of `decodeJSON` is unchanged. | `internal/api/contract.go` |
| `writeDryRunFailure` logs the time-limit case at Warn ("dry-run exceeded its time limit") and adds `org_id` from the request context to both of its log lines. | `internal/api/alert_rules.go`, `internal/api/dry_run_failure_test.go` |
| OpenAPI: the saved dry-run documents the optional body (`minimum` 1, `maximum` 365) and the look-back semantics (current-data estimate, not a replay; NULL `date_published` not counted or reported; matches, not notifications; ISO weeks from since's week; partial omits counts; 10 s limit and its problem type). `openapi.json` and `web/src/lib/api/schema.d.ts` are regenerated. | `internal/api/openapi_spec.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` |

## Decisions

- Pointer count fields (`total`, `in_cisa_kev`) carry `nullable:"false"`, as `TestResponseEncoding` requires for an `omitzero` pointer to a non-object; `by_severity` is a pointer to a struct and needs no tag.
- The mapping copies `samples` into a new slice and builds `per_week` fresh, so a nil slice from the evaluator is still written as `[]` when the look-back is counted.

## Gotchas

- `"lookback_days":"30"` (a string) answers 400, not 422: encoding/json/v2 reports a type mismatch as a decode failure, which `decodeJSON` answers 400 everywhere.

## Quality checks

- Red first: the shape test found no `lookback` member, the saved-endpoint tests got 200 for every refused body and no `lookback`, and `TestWriteDryRunFailure` found no log line for the time limit.
- `go test ./internal/api/ -count=1 -run 'TestDryRun_|TestDryRunResponse_LookbackShape|TestWriteDryRunFailure|TestResponseEncoding'`: pass.
- `GENERATE_OPENAPI=1 go test ./internal/api/ -run '^TestOpenAPISpec$'`, then `go test ./internal/api/ -run 'OpenAPI|TestResponseEncoding|TestSpec'`: pass.
- `npm run generate-api`, `npm run type-check`, `npm run lint`, `vitest --run` in `web/`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
