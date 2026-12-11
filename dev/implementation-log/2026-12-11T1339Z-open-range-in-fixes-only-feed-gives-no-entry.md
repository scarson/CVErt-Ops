# Open range in a fixes-only feed gives no entry

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a second-round review finding on the pull request: an OSV range with neither a fixed nor a last affected version in a fixes-only distribution was shown as `affected_no_fix` with a day count

## What was built

| Change | File | Description |
|---|---|---|
| Skip rule | `internal/fixstatus/assemble.go` | `addOSV` skips a range whose status would be `affected_no_fix` when `ecosystem.ListsFixesOnly(ecosystem)` holds. Such a feed lists issued fixes, so a range without one does not state that no fix exists. Feeds that list unfixed issues (Debian, Ubuntu and the others in `ecosystem`'s `listsUnfixed`) keep `affected_no_fix`. |
| Docs | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts`, `PLAN.md` §9.4 | The package `status` description and §9.4 state the rule. |
| Tests | `internal/fixstatus/assemble_test.go` | `TestAssembleOpenRange`: Debian 13 and Ubuntu 24.04 keep `affected_no_fix`; Alpine, an OSV Red Hat stream and AlmaLinux give no release. An Alpine release with an open range beside a fixed and a last-affected range keeps those two entries. |

## Key decisions

- **Only the open range is skipped.** A last-affected range in a fixes-only feed still gives `fixed_version_unknown`, as the finding scoped it.
- **A release whose ranges are all skipped disappears.** It has no statement left. The rows' advisory IDs are not shown for it.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ ./internal/store/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `golangci-lint run --allow-parallel-runners` on `internal/fixstatus` and `internal/api`: 0 issues.
- `npm run type-check`: pass. `npm run test:unit`: 47 files, 619 tests pass.
