# SCIM role changes in the same transaction

> **Date:** 2026-12-13
> **Branch:** `claude/scim-role-same-tx`
> **Plan:** follow-up to PR #302 (SCIM role recompute in one transaction), whose round 2 entry (`2026-12-13T2207Z-scim-role-recompute-codex-review-round-2.md`) left three request orderings open. Sam chose to fix them in their own PR.

## What was built

Each SCIM group member add, removal, mapping change and group delete now makes the role changes it causes in its own transaction. Before, the handlers read state in one transaction and recomputed roles in later ones. A concurrent change between the two could leave a role that no mapping gives, or skip a needed recomputation.

| Change | File |
|---|---|
| `AddSCIMGroupMemberAndSetRole` and `RemoveSCIMGroupMemberAndSetRole`: lock the SCIM group `FOR SHARE` (`LockSCIMGroupForMemberChange`, which reads the mapping), then the user's `org_members` row, then write the membership row. If the group maps a role, recompute the user's role. A removal recomputes even if the row was already gone, so a retry completes. | `internal/store/scim_roles.go`, `internal/store/queries/scim_groups.sql` |
| `UpdateSCIMGroupMappingAndSetRoles`: lock the group `FOR UPDATE` (`LockSCIMGroupForUpdate`) and read the current mapping. Write only the fields the request set. If the role mapping changed, lock each member in user ID order and recompute them. Return the old and new mapping and the members, for the handler's notification group sync. | `internal/store/scim_roles.go` |
| `DeleteSCIMGroupAndSetRoles`: lock the group `FOR UPDATE`, lock the members in user ID order, delete the membership rows and the group, and recompute each member. | `internal/store/scim_roles.go` |
| `RemoveOrgMember` locks the user's SCIM groups (`LockUserSCIMGroups`) before the membership row, the order the SCIM changes use. | `internal/store/org.go` |
| SCIM group POST, PUT and PATCH, SCIM group DELETE and the mapping PATCH call these methods. `finishSCIMMemberChange` logs the role change and runs the notification group sync. `processGroupMemberAdd`, `processGroupMemberRemove`, `recomputeSCIMRole` and the mapping diff helpers are removed. | `internal/api/scim_groups_handler.go`, `internal/api/scim_admin.go`, `internal/api/scim_roles.go` |
| `SCIMRoleScope`, `DeleteSCIMGroup`, `ListSCIMGroupMemberships` (store method) and the `IsSCIMGroupMember` query are removed. `RecomputeSCIMRole(ctx, orgID, userID, defaultRole)` stays as a standalone recomputation, used by the role rule tests. | `internal/store/scim_roles.go`, `internal/store/scim_groups.go` |
| PLAN.md §7.5 describes the transactions and the lock order. | `PLAN.md` |

Every transaction that changes SCIM groups, their members or org membership takes its locks in one order:
1. `scim_groups` rows.
2. `org_members` rows, in user ID order.
3. Membership rows.

Conflicting changes therefore run one after the other: a mapping change or delete waits for member adds and removals of the same group, and changes to one user wait for each other. Member adds and removals of one group run side by side. None wait in a cycle. The order is documented at the top of `internal/store/scim_roles.go`.

The three orderings left open by #302:
- **A mapping cleared, then a removal, before the PATCH lists members:** the removal now waits for the mapping change, which recomputes the user while they are still in the group.
- **Two mapping PATCHes:** each reads and writes the mapping under the group lock and writes only the fields it was sent.
- **A delayed add after the user left the org, rejoined and was re-added:** the add's recomputation is now in the add's transaction, so it cannot run late.

Tests:
- `TestGroupMapping_NotificationOnlyPatchKeepsCurrentRoleMapping` (`internal/api/scim_admin_test.go`) reproduces the stale mapping write. The PATCH is paused at its notification group check by an `ACCESS EXCLUSIVE` lock on `groups`; the role mapping is cleared meanwhile. It failed before the change: the PATCH wrote `admin` back.
- `internal/store/scim_roles_test.go` covers:
  - The role effects of each method.
  - `TestSCIMMemberChange_WaitsForMappingChange`, `TestSCIMMappingChange_WaitsForMemberChange` and `TestSCIMMemberChange_WaitsForMembershipRemoval`: each holds one change open and checks that the other waits, then acts on the result.
  - `TestDeleteSCIMGroupAndSetRoles_WaitsForAddInProgress`.
- `TestRemoveOrgMember_WaitsForSCIMGroupDelete` also probes the user's `org_members` row with `NOWAIT`.

The other two orderings cannot be held between their steps, because the step that would wait is a plain read. They are covered by the wait tests.

## Decisions

- **Removed tests:**
  - The three `TestProcessGroupMemberRemove_*` API tests called a helper that no longer exists; `TestRemoveSCIMGroupMemberAndSetRole` covers their cases.
  - `TestGroupMapping_SkipsMemberReplacedDuringPatch` and `TestGroupMapping_RecomputesMemberWhoLeftGroupDuringPatch` paused a mapping PATCH between members while a member left the org or the group. A removal now waits for the mapping change, so the test would block on the PATCH it holds.
- **Notification group sync** still runs after the transaction, in the handlers. It does not set roles.
- **The SCIM default role** is read before the transaction, as before. A change to the default role during a request applies from the next request.

## Quality checks

- **Mutation checks**, each restored afterwards:
  - With `RemoveOrgMember` locking the groups after the membership delete, `TestRemoveOrgMember_WaitsForSCIMGroupDelete` fails.
  - Without `FOR SHARE` on `LockSCIMGroupForMemberChange`, `TestSCIMMemberChange_WaitsForMappingChange` fails.
- `go test ./internal/store/ ./internal/api/ -count=1 -run 'SCIMGroup|SCIMMember|SCIMMapping|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
