# GIT ranges excluded from fix status

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a third-round review finding on the pull request: OSV GIT ranges, whose bounds are source commits, were shown and tracked as distribution fixes

## What was built

| Change | File | Description |
|---|---|---|
| Fix status | `internal/fixstatus/assemble.go` | `addOSV` skips a range with `RangeType` `GIT`, fixed, open or last-affected. |
| First-seen tracking | `internal/merge/pipeline.go` | `fixFirstSeenParams` skips GIT ranges, so the merge records no first-seen row for a commit. |
| Seed | `migrations/000069_cve_fix_first_seen.up.sql` | The seed adds `AND p.range_type IS DISTINCT FROM 'GIT'`. The migration is not yet on dev, so it is edited in place. Its comments hold no semicolon. |
| PLAN.md | §9.4 and Appendix A (`cve_fix_first_seen`) | State the exclusion. |
| Tests | `internal/fixstatus/assemble_test.go`, `internal/merge/pipeline_helpers_test.go`, `migrations/cve_fix_first_seen_test.go` | Each level has a Debian 12 `linux` package with an ECOSYSTEM range fixed in `6.1.159-1` and a GIT range "fixed" in a commit: only the ECOSYSTEM fix is shown, recorded and seeded. The fix-status case also has open and last-affected GIT ranges in Debian 13, which give no release. |

## Key decisions

- **`"GIT"` matched exactly.** The merge's `rangeClass` and `internal/check` compare the stored range type to `GIT` the same way; the OSV adapter stores the type as OSV sends it.
- **`IS DISTINCT FROM`** keeps rows with a NULL `range_type`, which are not GIT ranges.

## Quality checks

- `go test ./internal/fixstatus/ ./internal/check/`: pass.
- `go test ./internal/merge/ -run TestFixFirstSeenParams`: pass.
- `go test ./migrations/ -count=1 -timeout=600s -run CveFixFirstSeen`: pass.
- `go test ./internal/merge/ -count=1 -timeout=600s -run 'FixFirstSeen|FixStatus'`: pass.
- `go test ./internal/api/ ./internal/store/ -count=1 -timeout=600s -run 'FixStatus|Check'`: pass.
- Each new test failed first against the previous code.
- `golangci-lint run --allow-parallel-runners` on `internal/fixstatus`, `internal/merge`, `migrations`: 0 issues.
