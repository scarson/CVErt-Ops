# Fix-status review: test and helper follow-ups

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Follows:** `2026-12-11T1225Z-fix-status-input-read-in-one-snapshot.md` and `2026-12-11T1232Z-fix-status-endpoint.md` (the store read and the endpoint, changed here after code-quality review)

## What was built

| Change | Files | Description |
|---|---|---|
| Withdrawn OSV row in the read test | `internal/store/fix_status_test.go` (`TestFixStatusInput_ReadsCVEAndTrackerRows`) | A withdrawn OSV advisory of the CVE is ingested, and the test requires `FixStatusInput` to return it with `is_withdrawn` set. That is the documented contract: the store reads withdrawn rows and `fixstatus.Assemble` leaves them out. |
| `utcTime` reuses `fromNullTime` | `internal/store/fix_status.go` | Converts the copy that `fromNullTime` (`internal/store/feed.go`) returns to UTC, instead of repeating its NULL handling. |
| Logging test uses a context logger | `internal/api/cves_fix_status_test.go` (`TestLogUnreadableFixStatusSources`) | The test passes a logger in the context with `logpkg.WithLogger` instead of replacing `slog.Default`, so it runs in parallel and checks that the entry goes to the request's logger. |

## Quality checks

- The new assertion passed against the existing store code. Filtering rows that contain `"is_withdrawn"` out of the OSV rows in `FixStatusInput` made it fail (`OSV source IDs = [DEBIAN-CVE-2026-6950 USN-7001-1], want [... USN-7003-1]`); restored, file unchanged against git.
- `go test ./internal/store/ -count=1 -timeout=600s -run FixStatus` and `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|KeyScopeRouteInventory|OpenAPI'` pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/... ./internal/fixstatus/...`: 0 issues.
