# SCIM role changes in the same transaction: codex review round 3

> **Date:** 2026-12-13
> **Branch:** `claude/scim-role-same-tx` (PR #310)
> **Plan:** follows `2026-12-13T2307Z-scim-role-same-tx-codex-review-round-2.md`

## What was built

The third and last `codex exec --yolo` review confirmed several things:
- The role rules hold for each request on its own.
- The SCIM role transactions serialize the changes it examined.
- The production paths follow the documented lock order, with no cycle.
- The contention tests passed five runs each.

It found three issues, all fixed here.

| Finding | Change | File |
|---|---|---|
| Blocking: a delayed org member removal could delete a rejoined membership. `RemoveOrgMember` locks the user's SCIM groups before deleting the membership, so it can wait there, behind a mapping change or delete of a group. Meanwhile another removal can commit and the user can rejoin; the delete, which matched only org and user, then removed the new membership. | `RemoveOrgMember` reads the membership's `created_at` first (`GetOrgMemberCreatedAt`) and deletes only that membership (`DeleteOrgMember` takes `created_at`). A missing membership changes nothing. | `internal/store/org.go`, `internal/store/queries/org.sql` |
| PUT and PATCH recorded a successful audit entry before the response reload. A rename of a group deleted meanwhile changes no row, so the request answered 404 with a successful entry. | Both reload the group first (`reloadSCIMGroup`) and record success only once it is found. A missing group answers 404 with a failed entry. | `internal/api/scim_groups_handler.go`, `internal/api/scim_roles.go` |
| A failed reload was reported as a missing group (404), and failed member list reads were ignored. | A reload or member list read error answers 500 with a failed audit entry, in POST, PUT and PATCH. | `internal/api/scim_groups_handler.go`, `internal/api/scim_roles.go` |

Tests:
- `TestRemoveOrgMember_KeepsMembershipReplacedWhileWaiting` (`internal/store/org_member_removal_test.go`) failed before the change: the rejoined membership was deleted. A superuser transaction holds a group the user is in, so the removal waits at `LockUserSCIMGroups`; meanwhile the membership is removed and the user rejoins.
- `TestSCIMAudit_GroupDeletedDuringRename` (`internal/api/scim_audit_test.go`) failed before the change: the PATCH recorded a successful update. A delete holds the group while a rename waits, then commits.

The read-error path of the reload has no test: no test can make that single read fail without making the requests before it fail too.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'SCIMGroup|SCIMMember|SCIMMapping|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember|SkipsReplaced|TestUpdateAndRemoveOrgMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
