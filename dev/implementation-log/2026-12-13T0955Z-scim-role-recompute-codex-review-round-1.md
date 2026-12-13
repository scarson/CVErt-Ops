# SCIM role recompute: codex review round 1

> **Date:** 2026-12-13
> **Branch:** `claude/scim-recompute-race` (PR #302)
> **Plan:** follows `2026-12-13T0938Z-scim-role-recompute-in-one-transaction.md`

## What was built

A `codex exec --yolo` review confirmed that the role rules are unchanged, that the lock is correct under READ COMMITTED with RLS, and that no lock cycle exists. It found five issues. All five are fixed here.

| Finding | Change | File |
|---|---|---|
| Blocking: the acting SCIM group check in the mapping PATCH could leave a role with no source. A PATCH clearing an `admin` mapping lists user U. A concurrent SCIM request removes U from the group and skips its own recomputation, because it read the group as unmapped. The PATCH then skipped U because U had left the group, so U kept `admin`. | The mapping PATCH lists members with `ListSCIMGroupMemberships`, which returns each user's `org_members.created_at` (`MemberSince`), and recomputes with `SCIMRoleScope{MemberSince}`. A recomputation skips only a different membership (a rejoin), not a user who left the group. | `internal/api/scim_admin.go`, `internal/store/scim_groups.go`, `internal/store/scim_roles.go` |
| No API test showed that the mapping PATCH passes the right scope. | `TestGroupMapping_SkipsMemberReplacedDuringPatch` and `TestGroupMapping_RecomputesMemberWhoLeftGroupDuringPatch` pause the PATCH before its second member: a superuser transaction locks the first member's row, and `WaitForLockWait` holds until the PATCH waits on it. They then rejoin, or remove from the group, the second member before releasing. Members are listed by user ID, so the order is fixed. Checked: the first test fails with an empty scope, and the second fails with the acting group check. | `internal/api/scim_admin_test.go` |
| An add or removal decided whether to recompute from the group's `mapped_role` read when the request started. A mapping set or cleared in between could be missed (predates this PR). | `processGroupMemberAdd` and `processGroupMemberRemove` no longer take `hasMappedRole`. They pass `SCIMRoleScope{OnlyIfRoleMapped}`, which reads the mapping inside the recomputation's transaction. | `internal/api/scim_groups_handler.go`, `internal/store/scim_roles.go` |
| SCIM group DELETE listed members, then deleted the group in another transaction, so a member added in between kept a role from the group (predates this PR). | `DeleteSCIMGroup` deletes the members with `RETURNING`, then the group, in one transaction, and returns each removed membership (`DeleteSCIMGroupMemberships`). The handler recomputes for those memberships. | `internal/store/scim_groups.go`, `internal/store/queries/scim_groups.sql`, `internal/api/scim_groups_handler.go` |
| Comments, PLAN.md and the first entry overstated the check: an absent SCIM group row also follows an ordinary group removal. | PLAN.md §7.5 describes the scope rules. The store comments describe each scope field. | `PLAN.md`, `internal/store/scim_roles.go` |

The removal paths that the first entry listed as not covered are covered now. `RemoveSCIMGroupMember` returns the `MemberSince` of the membership its deleted row belonged to, or nil. `processGroupMemberRemove` recomputes for that membership only, and not at all when nothing was removed.

Store tests (`internal/store/scim_roles_test.go`):
- `SetsMappedRole`
- `SkipsReplacedMembership`
- `RecomputesListedMemberWhoLeftGroup`
- `InSCIMGroup`
- `OnlyIfRoleMapped`
- `WaitsForMembershipRemoval`
- `TestRemoveSCIMGroupMember_ReturnsMembership`
- `TestDeleteSCIMGroup_ReturnsMemberships`

## Decisions

- `org_members` has no ID column, and adding one needs a migration. `created_at` identifies a membership instead: a rejoin inserts a new row, whose `created_at` is a later transaction's `now()`.
- `SCIMRoleScope` has three independent fields, one per thing a caller observed:
  - `MemberSince`: the mapping PATCH, a removal and a delete.
  - `InSCIMGroup`: an add.
  - `OnlyIfRoleMapped`: an add and a removal.
- An add keeps the group membership check rather than an identity check: whatever removes the user from the group recomputes.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'RecomputeSCIMRole|RemoveSCIMGroupMember|DeleteSCIMGroup|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember'`: pass.
- Mutation checks on the mapping PATCH scope, described above; restored.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
