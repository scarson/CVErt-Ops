# Group member org check: codex review round 1

> **Date:** 2026-12-12
> **Branch:** `claude/group-member-org-check-114dc4`
> **Plan:** follows the group member org check entry of the same date (`2026-12-13T0512Z-group-member-org-check.md`)

## What was built

A `codex exec --yolo` review of the branch found two blocking problems. Both were confirmed with failing tests before the fix.

| Finding | Change | File |
|---|---|---|
| The SCIM group mapping PATCH (`internal/api/scim_admin.go`) copies every user ID in `scim_group_members` into the mapped notification group through `syncNotifGroupAdd`, with no org check. A SCIM client can store any user ID in a SCIM group, so a user of another org reached the notification group and its email showed in the member list. | `AddGroupMemberSCIMManaged` inserts only when the user has an `org_members` row in the org, and skips any other user without error. | `internal/store/queries/groups.sql` |
| `ListGroupMembers` joined `users` only, so any `group_members` row was listed with its email, including rows left behind when a user is removed from the org (`RemoveOrgMember` does not delete them) and rows written by an add that races a removal. | `ListGroupMembers` also joins `org_members` on the group's org. Deactivated members are still listed. | `internal/store/queries/groups.sql` |

Tests: `TestAddGroupMemberSCIMManaged_RequiresOrgMembership` and `TestListGroupMembers_OmitsUsersWithoutOrgMembership` (`internal/store/group_test.go`, both through `AppStore`), and `TestGroupMapping_SetNotificationGroup_SkipsNonMembers` (`internal/api/scim_admin_test.go`).

## Decisions

- The SCIM check is in the insert, not in `syncNotifGroupAdd`, so every caller of `AddGroupMemberSCIMManaged` gets it. The method keeps its `error`-only signature: its callers already treat a skipped add (a soft-deleted target group) as a no-op.
- Not fixed here: `RemoveOrgMember` leaves the user's `group_members` rows. With the list join they are not shown. A user who rejoins the org gets the old group memberships back. Recorded as a follow-up.
- `scim_group_members` can hold user IDs that are not in the org. Every path that acts on them now checks membership: role recompute and the direct notification sync read `GetOrgMemberFull` first, and the mapping path now goes through the checked insert.

## Quality checks

- Before the fix, the three new tests failed: the unknown user hit `group_members_user_id_fkey`, the removed member was listed, and the outsider's email was in the notification group.
- `go test ./internal/store/ ./internal/api/ -count=1 -run 'AddGroupMember|GroupMember|ListGroupMembers|RemoveGroupMember|NotifSync|AuditIntegration_Groups|GroupMapping|SCIMGroup|SCIME2E'`: pass (50 tests).
- `golangci-lint run --allow-parallel-runners`: 0 issues.
