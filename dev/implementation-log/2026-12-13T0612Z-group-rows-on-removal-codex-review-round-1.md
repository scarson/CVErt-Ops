# Group rows on removal: codex review round 1

> **Date:** 2026-12-13
> **Branch:** `claude/group-rows-on-removal-1b8508` (PR #299)
> **Plan:** follows `2026-12-13T0601Z-group-rows-deleted-on-org-member-removal.md`

## What was built

A `codex exec --yolo` review found five issues. It confirmed that the group adds serialize correctly with a removal under the app role, and that every new test failed against the code before the PR. Four findings are fixed here; each fix has a test that failed first, or a check that the test catches the regression.

| Finding | Change | File |
|---|---|---|
| `AddSCIMGroupMember` (SCIM group POST, PUT and PATCH) inserted any user ID without checking org membership. A SCIM add that ran during a removal, or arrived after it, left a `scim_group_members` row that took effect again when the user rejoined. | The insert runs only when the user has an `org_members` row in the org, locked `FOR KEY SHARE`, and skips any other user without error, as `AddGroupMemberSCIMManaged` does. An unknown user ID is now skipped instead of failing on the foreign key. | `internal/store/queries/scim_groups.sql` |
| `RemoveOrgMember` ran its group deletes even when it deleted no membership. With two overlapping removals, the second could delete the groups of a membership created after the first. | `DeleteOrgMember` is `:execrows`. When it deletes no row, `RemoveOrgMember` returns without touching group rows. | `internal/store/queries/org.sql`, `internal/store/org.go` |
| The lock test deleted rows in its own transaction, so it did not check `RemoveOrgMember`'s delete order. | `TestRemoveOrgMember_WaitsForGroupAddInProgress` holds an add open, with the membership locked, and runs `RemoveOrgMember` itself. It fails when the group deletes run before the membership delete (checked by reordering them). | `internal/store/org_member_removal_test.go` |
| `TestListGroupMembers_OmitsUsersWithoutOrgMembership` used `RemoveOrgMember`, which now deletes the row the test expects the list to filter. | The test deletes only the `org_members` row, as the superuser. | `internal/store/group_test.go` |

Other test changes:
- `TestAddSCIMGroupMember_RequiresOrgMembership`: a member and a deactivated member are added; a user of another org and an unknown ID are skipped.
- `TestRemoveOrgMember_SkipsGroupsWhenNoMembershipDeleted`: a removal waits on an open removal that also re-adds the user and their groups; the re-added rows stay.
- `TestGroupMemberAdds_WaitForMembershipRemoval` has a SCIM group case.
- `TestGroupMapping_SetNotificationGroup_SkipsNonMembers` writes the outsider's SCIM group row as the superuser, since `AddSCIMGroupMember` no longer accepts it.

## Decisions

- Not fixed here: the SCIM group mapping PATCH (`internal/api/scim_admin.go`) reads the SCIM group's members in one transaction and applies role recomputation and notification group adds in later ones. If the user is removed and rejoins between the two, the effects apply to the new membership. This predates the PR. Fixing it needs the PATCH's per-member work in one transaction with the membership row locked. It is recorded as a follow-up.
- SCIM group members are restricted to org members because SCIM provisions a user (`POST /Users` creates the membership) before an IdP can reference the user ID in a group. A reference to anyone else is skipped, as with the notification group sync.

## Quality checks

- Before the fix: the SCIM eligibility test failed on `scim_group_members_user_id_fkey`, the SCIM group race case returned without waiting on a lock, and the overlapping-removal test found the re-added rows deleted.
- `go test ./internal/store/ -count=1 -run 'TestAddSCIMGroupMember_RequiresOrgMembership|TestRemoveOrgMember_|TestGroupMemberAdds_WaitForMembershipRemoval|TestListGroupMembers|TestUpdateAndRemoveOrgMember|SCIM|Group|Mfa|MFA'`: pass.
- `go test ./internal/api/ -count=1 -run 'SCIM|Scim|GroupMapping|NotifSync|TestRemoveMember|TestGroupMembers|TestAddGroupMember'`: pass (123 tests).
