# SCIM role recompute in one transaction

> **Date:** 2026-12-13
> **Branch:** `claude/scim-recompute-race`
> **Plan:** follow-up to PR #299 (group rows deleted on org member removal), whose round 3 codex review entry (`2026-12-13T0630Z-group-rows-on-removal-codex-review-round-3.md`) left this race open

## What was built

The SCIM group mapping PATCH lists a SCIM group's members, then recomputes each member's role in separate transactions. A listed user who was removed from the org and rejoined in between was found in no SCIM group (#299 deletes their SCIM group rows on removal) and given the SCIM default role, which can be higher than the role they rejoined with.

| Change | File |
|---|---|
| `Store.RecomputeSCIMRole(ctx, orgID, userID, defaultRole, actingSCIMGroup)` does the work of `recomputeSCIMRole` in one `withOrgTx` transaction. It locks the `org_members` row `FOR NO KEY UPDATE` (`GetOrgMemberForSCIMRole`), returns without a change for a non-member, an owner or a SCIM-exempt member, and, when `actingSCIMGroup` is set, for a user no longer in that SCIM group (`IsSCIMGroupMember`). It then reads the user's SCIM groups and writes the role. It returns the change made, or nil. The role rules are unchanged. | `internal/store/scim_roles.go`, `internal/store/queries/scim_groups.sql` |
| `Server.recomputeSCIMRole` calls the store method and logs the change as before. | `internal/api/scim_roles.go` |
| Callers: the mapping PATCH (`internal/api/scim_admin.go`) and `processGroupMemberAdd` (group POST, PUT and PATCH add) pass the SCIM group they act for. `processGroupMemberRemove` (PUT and PATCH remove) and SCIM group DELETE pass none: the user has just left that group. | `internal/api/scim_admin.go`, `internal/api/scim_groups_handler.go` |
| PLAN.md §7.5 states the rule. | `PLAN.md` |

Tests (`internal/store/scim_roles_test.go`):
- `TestRecomputeSCIMRole_SkipsRejoinedMember`: after a removal and a rejoin as viewer, a recomputation acting for the old SCIM group, with default `member`, leaves the role at viewer. Before the change the role became member.
- `TestRecomputeSCIMRole_WaitsForMembershipRemoval`: a removal and rejoin held open in one transaction. The recomputation waits at its first statement (`WaitForLockWait`), then changes nothing. Before the change it read the old rows without waiting.
- `TestRecomputeSCIMRole_ActingGroupMember`: a member of the acting group gets the mapped role, and the change is reported.

`TestGroupMapping_SetRole_RecomputesEveryMember` (`internal/api/scim_admin_test.go`) checks that a mapping change still recomputes every member of the SCIM group and no one else. It passed before the change, as a guard. The existing `TestRoleRecompute_*`, SCIM group handler and SCIM end-to-end tests cover the other callers unchanged.

## Decisions

- `FOR NO KEY UPDATE` conflicts with the `DELETE` in `RemoveOrgMember`, so a recomputation and a removal of the same membership run one after the other. It does not conflict with the `FOR KEY SHARE` that group adds take, so SCIM adds are not slowed.
- Not covered: the remove and delete callers have no SCIM group to check. If a user is removed from a SCIM group (or the group is deleted), then removed from the org and rejoins before the recomputation runs, the rejoined user still gets the SCIM default role. Closing that needs the membership identity those callers saw (for example `org_members.created_at`, read in the transaction that deletes the SCIM group rows) passed to the recomputation.

## Quality checks

- Before the change, `TestRecomputeSCIMRole_SkipsRejoinedMember` failed (role became member) and `TestRecomputeSCIMRole_WaitsForMembershipRemoval` failed (no wait on `GetOrgMemberForSCIMRole`).
- `go test ./internal/store/ ./internal/api/ -count=1 -run 'RoleRecompute|RecomputeSCIMRole|SCIM|Scim|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
