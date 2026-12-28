# SCIM role changes in the same transaction: codex review round 2

> **Date:** 2026-12-13
> **Branch:** `claude/scim-role-same-tx` (PR #310)
> **Plan:** follows `2026-12-13T2256Z-scim-role-same-tx-codex-review-round-1.md`

## What was built

The second `codex exec --yolo` review confirmed several things:
- The role rules and recompute conditions match `dev`.
- The app role has the privileges it needs.
- No slow work happens inside the transactions.
- The eight wait tests passed five runs each.

It found five issues, all fixed here.

| Finding | Change | File |
|---|---|---|
| Blocking: a mapping change or group delete could recompute a replacement membership. `RemoveOrgMember` looks up the user's groups before its membership delete waits for an add in progress, so it can miss the group that add just joined, delete that row without the group's lock, and let the user rejoin while a mapping change or delete of the group is part-way through its members. | The mapping change and delete check each listed membership's `created_at` against the locked row and skip a replaced one (`setSCIMRoles`, and the lock loop of `DeleteSCIMGroupAndSetRoles`). | `internal/store/scim_roles.go` |
| Member handlers ignored `GroupFound == false` from a concurrent delete, recorded a successful update, and dereferenced a nil group on reload. | POST, PUT and PATCH answer 404 when a member change finds the group gone. The response reloads of PUT and PATCH answer 404 for a missing group. | `internal/api/scim_groups_handler.go` |
| The new early 500 skipped the request's audit entry, though earlier changes of the request had committed. | A request that stops partway records its audit entry with `Success: false` (`failSCIMGroupRequest`). The handlers' success entries use the same builder (`scimGroupAuditEntry`). | `internal/api/scim_groups_handler.go`, `internal/api/scim_roles.go` |
| The notification-only mapping test could not detect an unwanted recomputation. | A member's role is set by hand before the notification-only change, and must survive it. | `internal/store/scim_roles_test.go` |
| The `SCIMMemberChange.OrgMember` comment still said a removal of a non-member deletes the row. | It says nothing is changed. | `internal/store/scim_roles.go` |

New tests, each failing before its change or checked by a mutation that fails it:
- `TestUpdateSCIMGroupMappingAndSetRoles_SkipsReplacedMembership` and `TestDeleteSCIMGroupAndSetRoles_SkipsReplacedMembership` (`internal/store/scim_roles_test.go`). A superuser transaction holds the first listed member, so the change pauses there. Meanwhile the second member is replaced. Both tests failed before the change: the replacement got the SCIM default role.
- `TestSCIMAudit_GroupPatchFailedMemberChange` (`internal/api/scim_audit_test.go`): two adds, the second failing. It expects a 500, one failed audit entry, and the first add kept. It fails when the failed-request audit is removed.
- `TestSCIMAudit_GroupDeletedDuringPatch`: a delete holds the group while the PATCH's member add waits, then commits. It expects a 404 and a failed audit entry. It fails when the `GroupFound` checks are removed: the PATCH then records a successful update.
- The notification-only case in `TestUpdateSCIMGroupMappingAndSetRoles` fails when the role-mapping-unchanged guard is removed.

The SCIM audit test environment registers `POST /Groups` and `PATCH /Groups/{id}` for these tests.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'SCIMGroup|SCIMMember|SCIMMapping|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember|SkipsReplaced'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
