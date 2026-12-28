# Move the alert delivery snapshot type to the store

> **Date:** 2026-12-14
> **Commits:** `e5845f56` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 2 Task 2 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Building the payload at fire time")

## What was built

| Feature | Files | Description |
|---|---|---|
| `store.CVESnapshot` and `store.NewCVESnapshot` | `internal/store/cve_snapshot.go` | The alert delivery payload type, moved from `internal/notify` with the same fields, JSON tags and field order. The constructor takes the CVE's nullable columns and sets each pointer field (severity, CVSS v3, CVSS v4, EPSS) only when its column is non-null, so a null leaves the key out of the JSON and a non-null zero keeps it |
| Dispatcher uses the store type | `internal/notify/dispatcher.go` | `type cveSnapshot = store.CVESnapshot` keeps the name for every other use in `internal/notify`. `buildSnapshot` calls `store.NewCVESnapshot` |
| JSON pin | `internal/store/cve_snapshot_test.go` | `TestCVESnapshot_JSON`: five cases (all fields set, null severity and scores, valid zero scores, empty description, both booleans false) compared with hand-written JSON strings |

## Key implementation decisions

- **The description is passed as `row.DescriptionPrimary.String`**, as the plan specifies, rather than checking `Valid`. A null description has an empty `String`, and the `omitempty` tag drops an empty description either way, so the JSON is the same as before.
- **The test is a pure unit test in `package store_test`.** It needs no database, and runs in parallel with its subtests.

## Gotchas discovered

- None.

## Quality checks

- **Red run:** the build failed with `undefined: store.NewCVESnapshot`.
- **Tests:** `go test ./internal/store -run TestCVESnapshot -count=1` passed (1 test, 5 subtests). `go test ./internal/notify -count=1` passed unchanged (199 top-level tests, 447 including subtests, none skipped), `TestFanout_BuildSnapshot_FullCVEData` among them.
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
