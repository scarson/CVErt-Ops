# Fix-status enum tags pinned to the fixstatus values

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Follows:** `2026-12-11T1232Z-fix-status-endpoint.md` (the endpoint, whose spec enums are struct tags that repeat the `fixstatus` values as text)

## What was built

- `fixstatus.StatusesWorstFirst()` (`internal/fixstatus/status.go`) returns a copy of the statuses in the order `Worst` ranks them.
- `TestFixStatusEnumTagsMatchConstants` (`internal/api/cves_fix_status_test.go`) reads the `enum` tags of the response types with `reflect`. The release `status` enum must equal `StatusesWorstFirst()` in order, since its doc text lists the statuses worst first. The package `status` enum must hold the same values in any order. The `source`, `sources_unavailable`, `package_kind` and `fixed_at_source` enums must hold the values of their `fixstatus` constants.

## Key implementation decisions

- The source, package kind and date source lists are the constants named in the test, since `fixstatus` has no exported list of them. A constant whose value changes fails the test; a new constant does not until it is added to the test. Statuses have the exported list, so a new status fails the test at once.

## Quality checks

- `TestStatusesWorstFirst` failed to build before the function existed and passes after; it also checks that the returned slice is a copy.
- Mutation check: swapping two values of the release status tag and removing `unknown` from the `fixed_at_source` tag failed `TestFixStatusEnumTagsMatchConstants` on both; restored, and the file is unchanged against git.
- `go test ./internal/fixstatus/ -count=1` and `go test ./internal/api/ -count=1 -run 'TestFixStatusEnumTagsMatchConstants|OpenAPI'` pass. `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/fixstatus/...`: 0 issues.
