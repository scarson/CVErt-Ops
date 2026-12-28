# Group members: refuse users who are not members of the org

> **Date:** 2026-12-12
> **Branch:** `claude/group-member-org-check-114dc4`
> **Plan:** service-accounts plan (`dev/plans/2026-12-12-service-accounts-plan.md`, on its own branch), section 2.3 "Keeping service accounts out of paths for people" and task 1 "Group membership check", shipped alone ahead of that plan

## What was built

`POST /api/v1/orgs/{org_id}/groups/{group_id}/members` added any user UUID to a group, and `GET .../members` then returned that user's email. An admin of one org who knew a user ID from another org could read that user's email.

| Change | File | Description |
|---|---|---|
| Query | `internal/store/queries/groups.sql` | `AddGroupMember` is `:one`. An `eligible` CTE reads the user's `org_members` row in the group's org, the insert runs only if it exists, and the query returns `eligible` and `inserted` as two booleans. |
| Store | `internal/store/group.go` | `(*Store).AddGroupMember` returns `(eligible, inserted bool, err error)`. |
| Handler | `internal/api/groups.go` | 404 "user not found in org" when not eligible; 204 otherwise. The audit entry is written only when a row was inserted. |
| Tests | `internal/store/group_test.go`, `internal/store/org_tx_test.go`, `internal/api/groups_test.go`, `internal/api/audit_integration_test.go`, `internal/api/scim_notif_sync_test.go` | New `TestAddGroupMember_Eligibility` (store, run through `AppStore` so the check runs under RLS), `TestAddGroupMember_OtherOrgUser`, `TestAddGroupMember_UnknownUser`, and an audit subtest that a repeat add and a refused add write no entry. `TestAddGroupMember_Duplicate` requires 204 on the repeat add. Store tests that added users without an org membership now create one and assert each add was eligible and inserted. |

## Decisions

- **Two booleans, not a row count.** `ON CONFLICT (group_id, user_id) DO NOTHING` also inserts no row for a valid repeat add, so zero rows cannot mean "not eligible".
- **Deactivated org members are eligible.** Deactivation (`org_members.deactivated_at`) keeps a user's group memberships, `ListGroupMembers` lists them, and SCIM notification-group sync adds them (`GetOrgMemberFull` does not filter on `deactivated_at`). Refusing them only on the manual add path would be inconsistent. The check is a tenancy check, not an activity check.
- **`AddGroupMemberSCIMManaged` is unchanged.** SCIM calls it only for users it has already resolved in the org.

## Gotchas

- Before the fix, an unknown user UUID returned 500 from the `group_members_user_id_fkey` violation. It now returns 404, because the eligibility check runs before the insert.
- sqlc merged the repeated `sqlc.arg(org_id)` and `sqlc.arg(user_id)` into one parameter each. Postgres inferred the type of `$3` in `INSERT ... SELECT $1, $3, $2` from the target column, so no cast was needed.

## Quality checks

- Before the fix, the new API tests failed: the other-org add returned 204, and the unknown-user add returned 500.
- `go test ./internal/store/ ./internal/api/ -count=1 -run 'AddGroupMember|GroupMember|ListGroupMembers|RemoveGroupMember|NotifSync|AuditIntegration_Groups'`: pass (25 tests).
- `golangci-lint run --allow-parallel-runners`: 0 issues.
