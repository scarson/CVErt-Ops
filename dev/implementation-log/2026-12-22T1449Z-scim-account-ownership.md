# SCIM account ownership

**Date:** 2026-12-22
**Commits:** see the pull request of branch `claude/scim-account-ownership`
**Plan:** `dev/plans/2026-03-19-phase7-scim-provisioning-design-v2.md`, "Account ownership"; PLAN.md §7.5

## What was built

| Area | Files | Contents |
|---|---|---|
| Store | `internal/store/scim_users.go`, `queries/scim_users.sql` | `LinkSCIMUser`, `CreateSCIMUser`, `UpdateSCIMUser`, each one transaction |
| SCIM users | `internal/api/scim_users.go` | Create, PUT and PATCH call those methods; PUT and both PATCH shapes share `applySCIMUserUpdate` |
| SCIM groups | `internal/api/scim_groups_handler.go` | PATCH operations are all parsed before any is applied; `remove` of `members` without a value removes everyone |
| Invitations | `internal/store/org.go` | `AcceptOrgInvitation` re-reads the invitation `FOR UPDATE` |

## Key implementation decisions

- "Wholly managed" fails closed. Deactivated memberships and memberships of deleted orgs count as another org, and an identity of an earlier SCIM configuration counts as another identity, so recreating the configuration makes its accounts unmanaged.
- `UpdateSCIMUser` runs with RLS bypass. Under the org's own context the memberships of other orgs are invisible and every account would look managed.
- The account lock is `FOR UPDATE`. `FOR NO KEY UPDATE` does not conflict with the `FOR KEY SHARE` that a foreign key check takes, so a join or an identity link would pass it.
- The ownership check is a statement after the lock, not part of it: under READ COMMITTED only a later statement sees the rows a waited-for transaction committed.
- An account and its membership are created in one transaction. An account left without its membership would be refused as "not a member" on every retry.
- A used invitation is not an error for a user who is already a member, so two concurrent accepts by one user both succeed.
- `AcceptOrgInvitation` reports whether it created the membership, and only then does the handler write the audit entry: two concurrent accepts leave one entry, and a member's role is not recorded as granted again.

## Gotchas discovered

- `"value": null` on a member removal stays a no-op, which `TestSCIMPatchGroup_MemberValueAccepted` pins (JSON v2 migration plan, Task 2.2). An absent value is the remove-all of RFC 7644 §3.5.2.2. The two are told apart by `len(op.Value) == 0`.
- Only one account can be site admin (unique index), so a test that needs a site admin moves the flag.

## Quality checks

- `go test ./internal/api ./internal/store -count=1`: pass.
- Every store test of the SCIM user methods and of `AcceptOrgInvitation` fails when the rule it covers is taken out of the code (account, membership and invitation locks, RLS bypass, exemption, membership check, transaction boundary, letter case, expiry, used invitation).
- A 40-second mix of SCIM user, group, mapping, membership and invitation changes on the same few accounts from ten goroutines gave no deadlock.
- `golangci-lint run ./internal/api/... ./internal/store/...`: 0 issues.
- `security-review` skill: no failures.
