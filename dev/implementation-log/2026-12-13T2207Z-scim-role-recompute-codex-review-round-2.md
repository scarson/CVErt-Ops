# SCIM role recompute: codex review round 2

> **Date:** 2026-12-13
> **Branch:** `claude/scim-recompute-race` (PR #302)
> **Plan:** follows `2026-12-13T2159Z-scim-group-lock-order-on-member-removal.md`

## What was built

The third attempt at the second `codex exec --yolo` review completed; the first two stopped on a content-policy error, and their probes led to the two previous entries. It confirmed the role rules, the RLS privileges, the lock order on org member removal, and the lock-wait tests (five runs each). It reported seven findings. This entry fixes four of them; the other three are left for Sam (see Decisions).

| Finding | Change | File |
|---|---|---|
| A removal could change a role because of a mapping created after the user left the group. A user who joined as `member` and was in unmapped group G was removed from G; a mapping PATCH then set G to `admin`; the removal's recomputation saw the new mapping and wrote the SCIM default. `dev` kept `member`. | Adds and removals recompute only if the group mapped a role when the request read it, as on `dev`. `SCIMRoleScope.OnlyIfRoleMapped`, its query `SCIMGroupMapsRole`, `roleMappingScope` and `TestRecomputeSCIMRole_OnlyIfRoleMapped` are removed. | `internal/api/scim_groups_handler.go`, `internal/store/scim_roles.go`, `internal/store/queries/scim_groups.sql`, `internal/store/scim_roles_test.go` |
| A retried removal could not repair a request that removed the row and stopped before recomputing: the retry removed nothing and skipped. `dev` recomputed. | A removal from a mapped group recomputes even when it removed nothing, for the current membership (`MemberSince` nil). | `internal/api/scim_groups_handler.go` |
| `TestRemoveOrgMember_WaitsForSCIMGroupDelete` did not check the order of the group locks. | The test creates the group with the smaller ID second and probes the other group's row with `FOR UPDATE NOWAIT`. With `ORDER BY` removed from `LockUserSCIMGroups`, it failed three runs out of three; restored. | `internal/store/org_member_removal_test.go` |
| PLAN.md and the comments overstated the guarantees. Two memberships created in one transaction share `created_at`, and the mapping check described in PLAN.md had changed. | The `MemberSince` comment states the limit, and no request removes and re-adds a user in one transaction. PLAN.md §7.5 describes the request-time mapping check and the remaining limit. The probes entry's claim that an extra recomputation is always correct is corrected. | `internal/store/scim_roles.go`, `PLAN.md`, `2026-12-13T1004Z-scim-role-recompute-review-probes.md` |

Tests: `TestProcessGroupMemberRemove_UnmappedAtRequestStartKeepsRole` and `TestProcessGroupMemberRemove_RetryRecomputes` (`internal/api/scim_roles_test.go`) both failed before the change.

## Decisions

- **The bar for this PR is that no ordering of requests ends worse than on `dev`.** Each review round found another ordering, because these SCIM requests read state in one transaction and recompute roles in a later one. Narrowing one ordering opened another: the in-transaction mapping check fixed one case and caused the two regressions fixed above. Returning to `dev`'s request-time mapping check reopens round 1's mapping-staleness finding, which exists on `dev`.
- **Left for Sam:** three findings that also exist on `dev`.
  - Finding 1: a mapping cleared before the mapping PATCH lists members, with a removal in between. Both requests skip the recomputation.
  - Finding 2: two mapping PATCHes. A notification-only PATCH writes back a stale role mapping and recomputes no one.
  - Finding 3: a delayed add after the user left the org, rejoined and was re-added to the group. It recomputes for the new membership. On `dev` it recomputed with no check at all.
- **The complete fix** is to recompute affected roles in the same transaction as each membership or mapping change, with one lock order across SCIM groups and org memberships. That restructures the SCIM group and mapping handlers. It is a separate piece of work for Sam to decide on.

## Quality checks

- `go test ./internal/store/ ./internal/api/ -count=1 -run 'TestProcessGroupMember|TestRemoveOrgMember_|TestGroupMemberAdds_|TestDeleteSCIMGroup_|RecomputeSCIMRole|RemoveSCIMGroupMember|SCIM|Scim|RoleRecompute|GroupMapping|NotifSync|Group|TestRemoveMember'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/...`: 0 issues.
