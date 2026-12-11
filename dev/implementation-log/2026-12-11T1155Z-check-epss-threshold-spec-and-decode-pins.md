# Version check epss_threshold: spec bounds and decode failures pinned

## What was built

- `TestOpenAPISpec_CheckEPSSThresholdBoundsMatchHandler` ties the published `exclusiveMinimum: 0` and `maximum: 1` of `CheckRequest.epss_threshold` to the range the handler validates by hand (the handler decodes chi bodies with `decodeJSON`, so huma does not enforce the tags). Shown to fail with `maximum:"2"`.
- `TestCheckAPI_EPSSThreshold` also pins `1e400` as 400: a number no float64 holds fails to decode, like a string or any field of the wrong type, rather than reaching the 422 range check.
- The `epss_threshold` doc says omitted or null means the default; the spec marks the field optional, not nullable, as for other optional request fields. `openapi.json` and `web/src/lib/api/schema.d.ts` regenerated.

## Decisions

From the Task 4 code review's minor items. Not done: naming the KEV feed in the integration test with `kev.SourceName`, because the test function has a local `kev` variable that shadows the package; the literal `"kev"` stays. `check.Results.ExploitData` stays zero from evaluation (stale false); the one caller, `runCheck`, sets it and `TestCheckAPI_ExploitDataWithoutFeedRows` guards that.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestCheckAPI_EPSSThreshold|TestOpenAPISpec|TestCheckResponseTypesMatchResults|TestResponseEncoding'` passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
