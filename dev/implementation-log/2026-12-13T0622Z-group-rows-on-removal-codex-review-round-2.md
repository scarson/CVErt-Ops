# Group rows on removal: codex review round 2

> **Date:** 2026-12-13
> **Branch:** `claude/group-rows-on-removal-1b8508` (PR #299)
> **Plan:** follows `2026-12-13T0612Z-group-rows-on-removal-codex-review-round-1.md`

## What was built

The second `codex exec --yolo` review confirmed the round 1 fixes: the three adds and the removal lock in one order, a removal that deletes nothing leaves group rows alone, and each new test fails against the code it guards. It reported three findings. One was fixed and one was a comment correction; the third was not fixed (see Decisions).

| Finding | Change | File |
|---|---|---|
| A SCIM request that started before a removal could still add the rejoined user to a notification group. The SCIM group PATCH runs `AddSCIMGroupMember`, then `processGroupMemberAdd` in a later transaction. If `AddSCIMGroupMember` skipped the user, or the user was removed after it ran, and the user rejoined before the notification sync, the sync added the new membership to the notification group with no SCIM group row behind it. A later SCIM PUT has no row to diff, so it never takes the user out. The mapping PATCH has the same gap. | `AddGroupMemberSCIMManaged` takes the SCIM group it acts for (`syncNotifGroupAdd` already received it and ignored it) and adds the user only if they are in that SCIM group. A removal deletes the user's SCIM group rows, so a sync still running from before the removal adds a rejoined user only if the IdP has put them back in that SCIM group. | `internal/store/queries/groups.sql`, `internal/store/group.go`, `internal/api/scim_notif_sync.go` |
| The `RemoveOrgMember` comment said group rows that remain after a zero-row delete belong to a later membership; they can also be rows left from before this change. | The comment says only what a zero-row delete may mean. | `internal/store/org.go` |

Tests: `TestAddGroupMemberSCIMManaged_RequiresSCIMGroupMembership` (`internal/store/group_test.go`: a member outside the SCIM group and a rejoined user are skipped) and `TestNotifSync_Add_SkipsRejoinedMember` (`internal/api/scim_notif_sync_test.go`). Both failed before the change. Tests that call `AddGroupMemberSCIMManaged` or `syncNotifGroupAdd` now put the user in the SCIM group first.

PLAN.md §7.5 (SCIM groups) states the rule.

## Decisions

- Not fixed here: role recomputation in the SCIM group mapping PATCH (`internal/api/scim_admin.go`) can still reach a rejoined user. The PATCH reads the SCIM group's members, and if one of them is removed and rejoins before their recomputation runs, `recomputeSCIMRole` finds them in no SCIM group and gives them the SCIM default role. Before this PR, the leftover SCIM group rows applied the old mapped roles to a rejoined user at every recomputation, with no race needed. Closing the race needs the PATCH's per-member work in one transaction with the membership row locked, which is the follow-up recorded in round 1.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'Group|SCIM|Scim|NotifSync|TestRemoveOrgMember_|TestRemoveMember|TestUpdateAndRemoveOrgMember|GroupMapping'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
