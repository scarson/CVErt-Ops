# SCIM group lock order on org member removal

> **Date:** 2026-12-13
> **Branch:** `claude/scim-recompute-race` (PR #302)
> **Plan:** follows `2026-12-13T1004Z-scim-role-recompute-review-probes.md`

## What was built

The relaunched second `codex exec --yolo` review also stopped with a content-policy error before writing findings, so it does not count as a round. Before it stopped, one of its probes made the database report `deadlock detected (SQLSTATE 40P01)` in `RemoveOrgMember`. The probe ran two SCIM group deletes and two org member removals at once, over two users who were each in both groups.

Both operations delete several `scim_group_members` rows in one statement:
- A group delete covers one group's rows (`DeleteSCIMGroupMemberships`).
- A member removal covers one user's rows across groups (`DeleteUserSCIMGroupMemberships`, added in #299).

Each takes its rows in plan order. With four transactions whose row sets cross, each can hold a row another one needs. PostgreSQL then aborts one transaction. Its work rolls back, so no data is lost, but the request fails.

| Change | File |
|---|---|
| `RemoveOrgMember` locks the `scim_groups` rows of the user's groups `FOR KEY SHARE`, in group ID order (`LockUserSCIMGroups`), before deleting the user's SCIM group rows. A group delete holds its group row `FOR UPDATE` (`LockSCIMGroupForDelete`), which conflicts with that lock. A removal and a group delete of a shared group therefore queue at the group row and never wait on each other's member rows. Every multi-row path takes its group locks in one order, so no cycle can form. | `internal/store/queries/scim_groups.sql`, `internal/store/org.go` |

`FOR UPDATE` on the member rows themselves would need the UPDATE privilege on `scim_group_members`, which the app role does not have; that would mean a grant migration. The app role does have UPDATE on `scim_groups`.

Lock order on the paths involved:
- Org member removal: `org_members` (DELETE), then `scim_groups` (KEY SHARE, in order), then `scim_group_members`.
- SCIM group add: `org_members` (KEY SHARE), then `scim_groups` (KEY SHARE, by the foreign key check).
- SCIM group delete: `scim_groups` (FOR UPDATE), then `scim_group_members`. It does not lock `org_members`.
- A mapping update takes NO KEY UPDATE on `scim_groups`, which does not conflict with KEY SHARE.

Test: `TestRemoveOrgMember_WaitsForSCIMGroupDelete` (`internal/store/org_member_removal_test.go`). A group delete holds its group row. The removal waits at `LockUserSCIMGroups`, and while it waits, the user's row in the other group can be locked with `NOWAIT`. Before the change, the removal did not wait.

## Quality checks

- Codex's probes for the earlier fixes mutated each of them, and each mutation failed its test (`TestDeleteSCIMGroup_WaitsForAddInProgress`, `TestRecomputeSCIMRole_InSCIMGroup`, `TestRecomputeSCIMRole_OnlyIfRoleMapped`, `TestRecomputeSCIMRole_SkipsReplacedMembership`, `TestRecomputeSCIMRole_WaitsForMembershipRemoval`, both mapping PATCH API tests and `TestProcessGroupMemberRemove_GroupMappedAtRequestStart`). Its scratch was removed.
- `go test ./internal/store/ -count=1 -run 'TestRemoveOrgMember_|TestGroupMemberAdds_|TestDeleteSCIMGroup_|RecomputeSCIMRole|SCIM|Group'`: pass.
- `go test ./internal/api/ -count=1 -run 'SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|TestProcessGroupMember|TestRemoveMember|Group'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
