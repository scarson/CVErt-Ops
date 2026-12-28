# Group member org check: codex review round 2

> **Date:** 2026-12-12
> **Branch:** `claude/group-member-org-check-114dc4`
> **Plan:** follows the codex review round 1 entry of the same date (`2026-12-13T0530Z-group-member-org-check-codex-review-round-1.md`)

## What was built

The second `codex exec --yolo` review confirmed both round-1 fixes and found no remaining cross-org email disclosure in the group paths. It reported one nit, fixed here:

| Finding | Change | File |
|---|---|---|
| `TestAddGroupMember_Eligibility` checked the returned flags and the member list, which now hides users without an org membership. A query that wrote a row for a refused user while returning `false, false` would pass both checks. | The test also counts the stored `group_members` rows for the group, through the superuser connection, and requires exactly the two eligible users. | `internal/store/group_test.go` |

## Quality checks

- `go test ./internal/store/ -count=1 -run 'TestAddGroupMember_Eligibility$'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
