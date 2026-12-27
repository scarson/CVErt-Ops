# An active owner in every organization

> **Date:** 2026-12-25
> **Commits:** `7b643cc8` and the following on `claude/last-owner`

## What was built

| Feature | Files | Description |
|---|---|---|
| Active owner rule | `internal/store/org_owner.go`, `internal/store/queries/org_owner.sql` | An owner's membership is removed or deactivated only while another owner stays whose membership is active and whose account is enabled. Check and write are one transaction. |
| Member routes | `internal/api/orgs.go` | The refusals keep their statuses (403 for a removal, 400 for a deactivation) and say what must stay. |
| SCIM deactivation | `internal/api/scim_users.go` | The delete, replace and patch requests leave the decision to the store and answer 400 when it refuses. |
| Owner count | `CountActiveOrgOwners` | Leaves out owners whose account is disabled. |

PLAN.md §7.3 has the table of what may and may not take an owner away.

## Key implementation decisions

- **Row locks, not a lock of its own.** The rule joins the lock order that SCIM role changes and member removals follow (`internal/store/scim_roles.go`): SCIM groups, then `org_members` rows in user ID order, then group rows. The advisory lock of the member limit was not used: only invitations take it, and a transaction must take it before any row, so it says nothing about a transaction that changes a membership.
- **Only an owner whose row is held counts.** The transaction locks the member's row and those of all owners that are not deactivated, and looks among these for one with an enabled account. An owner who is reactivated during the wait is not held and does not count. The change is then refused, and succeeds when it is sent again.
- **The role is read under the lock.** For a caller below owner the handler uses `RemoveOrgMemberBelowOwner` or `DeactivateOrgMemberBelowOwner`, which refuse a member who is an owner when the change is made. `UpdateOrgMemberRole` refuses every owner.
- **Disabling an account takes no lock and always goes through.** A site admin must be able to stop an account at once.
- **An owner who does not count can go.** One whose membership is deactivated or whose account is disabled can be removed while another owner is active.
- **SCIM does not count owners first.** A count of the org's active owners says nothing about who the request names: with one active owner left, it also refused to deactivate an owner whose account is disabled, who would have had access again once the account was enabled. It also left a refusal in the store to be answered with 500.
- **`GetOrgOwnerCount` and its test are gone.** The rule replaces its only use.

## Gotchas discovered

- **Row level security hid a missing `org_id` condition from the tests.** With the condition taken out of the lock query, the tests on the app role still passed. `TestTakeAwayOwner_CountsOwnersOfTheOrg` runs without row level security.
- **A removal waits in another statement.** Two overlapping removals of one member meet at `LockMemberAndActiveOwners`, before `DeleteOrgMember`, so `TestRemoveOrgMember_SkipsGroupsWhenNoMembershipDeleted` waits for that name.

- **SCIM group changes lock several memberships as well.** `TestTakeAwayOwner_WithSCIMGroupChanges` runs a mapping change, a group delete, a member add and the end of SCIM exemptions together with removals and deactivations of the group's owners. With the lock query in the opposite order it fails with a deadlock.

## Quality checks

- **Deliberate breaks:** 24, each caught by a test that names the rule.
- **golangci-lint:** 0 issues in `internal/store` and `internal/api`.
- **Web:** type-check, lint and the tests of the members page pass.
- **Tests:** `internal/store` and `internal/api` in full; the results are in the pull request.
