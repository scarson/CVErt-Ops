# JSON null stored rows are unreadable

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a third-round review finding on the pull request: JSON `null` was accepted as a readable row

## What was built

| Change | File | Description |
|---|---|---|
| Object decode | `internal/fixstatus/assemble.go` | `decodeObject` requires stored JSON to start, after whitespace, with `{` before decoding. `json.Unmarshal` accepts `null` without error and leaves the value zero, so a null OSV row read as a live row with no packages, a null Red Hat row as a live row that kept the enrichment unreported, and a null enrichment as an empty one. All three decode sites (`addOSV`, `liveRedHatEnrichment`, `addRedHat`) use it. |
| PLAN.md | §9.4 | Stored JSON that is not an object, null included, counts as unreadable. |
| Tests | `internal/fixstatus/assemble_test.go`, `internal/fixstatus/redhat_live_test.go` | Null OSV rows (one with surrounding whitespace), a null Red Hat row and a null enrichment are reported in `sources_unavailable` and, for rows, `UnparsedSourceIDs`. A null Red Hat row beside a withdrawn one keeps a readable enrichment and is reported. |

## Key decisions

- **A null Red Hat row keeps the enrichment.** It is unreadable, so it is not known to be withdrawn, the same rule as any other unreadable Red Hat row.
- **Empty enrichment still means "no row".** `addRedHat` treats zero-length input as a CVE without a Red Hat enrichment row before decoding, as before; only stored content that is not an object is unreadable.

## Quality checks

- `go test ./internal/fixstatus/ ./internal/check/`: pass; the new cases failed first.
- `go test ./internal/api/ ./internal/store/ -count=1 -timeout=600s -run 'FixStatus|Check'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/fixstatus/...`: 0 issues.
