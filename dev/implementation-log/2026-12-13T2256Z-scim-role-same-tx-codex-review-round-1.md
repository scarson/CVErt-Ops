# SCIM role changes in the same transaction: codex review round 1

> **Date:** 2026-12-13
> **Branch:** `claude/scim-role-same-tx` (PR #310)
> **Plan:** follows `2026-12-13T2247Z-scim-role-changes-in-the-same-transaction.md`

## What was built

A `codex exec --yolo` review confirmed several things:
- The role rules and the conditions for recomputing match `dev` for each request taken on its own.
- Every path follows the documented lock order.
- The app role has the privileges the locks need.
- No transaction spans notification sync, audit logging or outbound calls.
- The wait tests passed five runs each.

It found five issues, all fixed here.

| Finding | Change | File |
|---|---|---|
| Blocking: `RemoveSCIMGroupMemberAndSetRole` deleted the SCIM group row even when the user was not a member of the org. A row present then could belong to a membership created after the lookup, which the removal had not locked, so it could take a rejoined user out of a group they were just added to. | A removal of a user who is not a member of the org changes nothing. Removing the user from the org already deleted their rows. | `internal/store/scim_roles.go` |
| Before this PR, a failed role recomputation came after the membership change had committed. Now it rolls the change back, yet the handlers logged the error and answered as if the change had been made. | SCIM group POST, PUT and PATCH answer with a SCIM 500 when a member add or removal fails. | `internal/api/scim_groups_handler.go` |
| The wait tests did not show that the mapping change and its role changes become visible together. | `TestUpdateSCIMGroupMappingAndSetRoles_OneTransaction`: while the mapping change waits to lock its second member, another connection sees neither the new mapping nor the first member's new role; after commit it sees both. | `internal/store/scim_roles_test.go` |
| `RemoveSCIMGroupMember` still returned the removed membership's `created_at`, though nothing used it and its test was gone. | It is a plain delete again, returning only an error. | `internal/store/queries/scim_groups.sql`, `internal/store/scim_groups.go` |
| PLAN.md and the first entry said all changes to one group run one after the other; member adds and removals of one group run side by side. | Both now say which changes wait for which. | `PLAN.md`, `2026-12-13T2247Z-scim-role-changes-in-the-same-transaction.md` |

Tests:
- `TestRemoveSCIMGroupMemberAndSetRole_NonMemberChangesNothing` (`internal/store/scim_roles_test.go`) failed before the change: the row was deleted.
- `TestSCIMPatchGroup_AddFailureReturnsError` (`internal/api/scim_groups_handler_test.go`) failed before the change: the PATCH answered 200. It makes the role write fail with a check constraint added to its own database.

## Decisions

- When a member change fails, the request stops at that change. Earlier changes in the same SCIM request have committed, as before this PR. A SCIM PATCH or PUT is not atomic across its operations.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'SCIMGroup|SCIMMember|SCIMMapping|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveOrgMember_|TestRemoveMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
