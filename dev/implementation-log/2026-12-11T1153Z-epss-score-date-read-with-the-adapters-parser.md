# EPSS score date read with the adapter's parser

## What was built

`ExploitDataStatus` reads the EPSS cursor's `score_date` with `feed.ParseTime`, the multi-layout parser the EPSS adapter itself accepts it with, instead of `time.Parse(time.RFC3339, ...)`. Two new `TestExploitDataStatus` cases: a score date with no zone (read as UTC) and one with no time are fresh.

## Gotchas

Found by the `pitfall-check` skill (feed timestamps must not be parsed with `time.RFC3339` alone). The EPSS adapter stores the score date verbatim from the score file's first line and accepts any layout `feed.ParseTime` reads, so an RFC 3339-only reader would have shown `epss_score_date: null` and `stale: true` for every check while the adapter kept succeeding. `internal/feed` does not import `internal/check`, so the import adds no cycle.

## Quality checks

- The two new cases failed before the change and pass after; `go test ./internal/check/ -count=1` passes.
- `go build ./...`, `go vet`, `golangci-lint run --allow-parallel-runners ./internal/check/...`: clean.
- Pitfall check of the branch's check changes (`internal/check`, `internal/store/check.go`, `internal/api/check.go`): no other findings. `TestResponseEncoding` (JSON v1/v2 response parity) and `TestHumaBodyMemberNamesMatchExactly` pass.
