# SCIM role recompute: fixes from the second review's probes

> **Date:** 2026-12-13
> **Branch:** `claude/scim-recompute-race` (PR #302)
> **Plan:** follows `2026-12-13T0955Z-scim-role-recompute-codex-review-round-1.md`

## What was built

The second `codex exec --yolo` review stopped with a content-policy error before writing findings, so it does not count as a review round. Before it stopped, it had written two probe tests in its scratch directory. Each probe showed a defect in the round 1 changes, and both are fixed here with tests that failed first.

| Defect | Change | File |
|---|---|---|
| `DeleteSCIMGroup` read and deleted the members in one statement, then deleted the group. An add that committed during the delete was not returned. The group's cascade still removed its row, so the role the add granted was never recomputed. | `DeleteSCIMGroup` first locks the group row `FOR UPDATE` (`LockSCIMGroupForDelete`). An add holds `FOR KEY SHARE` on that row through its foreign key check, so the delete waits for adds in progress and then sees their rows. Later adds wait for the delete, then fail on the missing group. | `internal/store/queries/scim_groups.sql`, `internal/store/scim_groups.go` |
| Round 1 made a SCIM group removal recompute only if the group mapped a role when the recomputation ran. Suppose a mapping PATCH clears an `admin` mapping and the removal follows. The removal then skipped, and the PATCH listed members after the removal, so the user kept `admin`. Before this PR, the removal used the mapping read at request start, and recomputed. | `processGroupMemberAdd` and `processGroupMemberRemove` again take `hadMappedRole` from the request. `roleMappingScope` recomputes if the group mapped a role then, and otherwise only if it maps one when the recomputation runs. (This entry first claimed an extra recomputation is always correct. That is wrong: a recomputation can replace a role set by hand, and the codex review round 2 entry of 2026-12-13 returns to the request-time mapping check.) | `internal/api/scim_groups_handler.go` |

Tests:
- `TestDeleteSCIMGroup_WaitsForAddInProgress` (`internal/store/scim_roles_test.go`): an add is held open in a superuser transaction, and the delete returns both members.
- `TestProcessGroupMemberRemove_GroupMappedAtRequestStart` (`internal/api/scim_roles_test.go`): the mapping is cleared before the removal, and the role falls back to the default.

## Quality checks

- Before the fix, both tests failed: the delete returned only the original member, and the role stayed `admin`.
- `go test ./internal/api/ ./internal/store/ -count=1 -run 'TestProcessGroupMemberRemove_GroupMappedAtRequestStart|TestDeleteSCIMGroup_|RecomputeSCIMRole|RemoveSCIMGroupMember|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
