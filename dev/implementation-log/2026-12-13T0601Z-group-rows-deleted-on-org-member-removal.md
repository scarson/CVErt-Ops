# Group rows deleted on org member removal

> **Date:** 2026-12-13
> **Branch:** `claude/group-rows-on-removal-1b8508`
> **Plan:** follows the group member org check entries of 2026-12-12 (`2026-12-13T0512Z-group-member-org-check.md` and its codex review round), which recorded this as a follow-up

## What was built

Removing a person from an org now deletes their group memberships in that org, so a user who rejoins the org starts with no groups.

| Change | File |
|---|---|
| `RemoveOrgMember` deletes the `org_members` row, then the user's `group_members` rows (`DeleteUserGroupMemberships`) and `scim_group_members` rows (`DeleteUserSCIMGroupMemberships`) in that org, in one `withOrgTx` transaction. | `internal/store/org.go`, `internal/store/queries/groups.sql`, `internal/store/queries/scim_groups.sql` |
| `AddGroupMember` and `AddGroupMemberSCIMManaged` lock the user's `org_members` row `FOR KEY SHARE` in their eligibility check. An add that runs during a removal waits for it and then adds nothing. | `internal/store/queries/groups.sql` |
| PLAN.md §7 (Groups) states the removal rule. | `PLAN.md` |

Tests:
- `internal/store/org_member_removal_test.go`: removal deletes manual, SCIM-managed and SCIM group rows and leaves other members' rows and the user's rows in another org; a rejoin shows no groups; both group adds wait for a removal in progress and then add nothing.
- `TestRemoveMember_DeletesGroupMemberships` (`internal/api/orgs_test.go`): DELETE `/members/{user_id}`, rejoin, and the group lists nobody; the user's group in another org still lists them.
- `TestGroupMapping_SkipsSCIMGroupsOfRemovedMember` (`internal/api/scim_admin_test.go`): after removal and rejoin as viewer, mapping the user's former SCIM group to `admin` and a notification group leaves them a viewer and outside the notification group.

## Decisions

- Removal paths: `RemoveOrgMember` is the only code that deletes an `org_members` row, and the member DELETE handler (`removeMemberHandler`, `internal/api/orgs.go`) is its only caller. SCIM DELETE `/Users/{id}` and the SCIM `active: false` paths deactivate (`DeactivateOrgMember`) and keep group rows, as before. No code deletes a user or an org. If one is added, the `users` and `organizations` foreign keys of `org_members`, `group_members` and `scim_group_members` are all `ON DELETE CASCADE`, so the rows go together.
- `scim_group_members` is cleared too. Left in place, its rows came back into effect on rejoin: `recomputeSCIMRole` takes the highest mapped role over `ListUserSCIMGroups`, and the mapping PATCH adds every SCIM group member to the mapped notification group. The API test showed a rejoined viewer raised to admin. The IdP still lists the user in the group. Once the user is back in the org, the IdP's next membership update for that group writes the row again, which is the IdP's decision.
- Deleting the membership first, with the adds locking that row, closes a race. Without the lock, an add reads the still-committed membership row while the removal is open, writes its group row after the removal's group delete ran, and commits after it, leaving an orphan row. `FOR KEY SHARE` conflicts with DELETE but not with role or deactivation updates.
- No migration: old databases may hold orphan rows, but there are no real users.

## Quality checks

- Before the change, all six new tests failed: group and SCIM rows remained after removal, the rejoined user was listed in the old group and SCIM group, the adds returned without waiting on a lock, and the rejoined viewer became admin.
- `go test ./internal/store/ -count=1 -run 'TestRemoveOrgMember_|TestGroupMemberAdds_WaitForMembershipRemoval|TestAddGroupMember|TestListGroupMembers|TestUpdateAndRemoveOrgMember|Group'`: pass.
- `go test ./internal/api/ -count=1 -run 'TestRemoveMember|TestGroupMapping|TestGroupMembers|TestAddGroupMember|TestNotifSync|TestSCIM.*Group'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
