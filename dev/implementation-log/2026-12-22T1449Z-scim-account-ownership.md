# SCIM account ownership

**Date:** 2026-12-22
**Commits:** see the pull request of branch `claude/scim-account-ownership`
**Plan:** `dev/plans/2026-03-19-phase7-scim-provisioning-design-v2.md`, "Account ownership"; PLAN.md §7.5

## What was built

| Area | Files | Contents |
|---|---|---|
| Store | `internal/store/scim_users.go`, `queries/scim_users.sql` | `LinkSCIMUser`, `CreateSCIMUser`, `UpdateSCIMUser`, each one transaction |
| SCIM users | `internal/api/scim_users.go` | Create, PUT and PATCH call those methods; PUT and both PATCH shapes share `applySCIMUserUpdate` |
| SCIM groups | `internal/api/scim_groups_handler.go` | PATCH operations are all parsed before any is applied; `remove` of `members` without a value removes everyone, `replace` of `members` leaves those listed; `add` or `replace` sets `displayName` or `externalId` (`PatchSCIMGroup`); without a path the value object names the attributes |
| Invitations | `internal/store/org.go` | `AcceptOrgInvitation` re-reads the invitation `FOR UPDATE` |

## Key implementation decisions

- "Wholly managed" fails closed. Deactivated memberships and memberships of deleted orgs count as another org, and an identity of an earlier SCIM configuration counts as another identity, so recreating the configuration makes its accounts unmanaged.
- `UpdateSCIMUser` runs with RLS bypass. Under the org's own context the memberships of other orgs are invisible and every account would look managed.
- The account lock is `FOR UPDATE`. `FOR NO KEY UPDATE` does not conflict with the `FOR KEY SHARE` that a foreign key check takes, so a join or an identity link would pass it.
- A changed email is written by `setUserEmail`, like every other change of an address: the account is unverified again, and the links and codes mailed before stop working. It takes the account row `FOR NO KEY UPDATE`, which the `FOR UPDATE` of the ownership check already covers.
- The ownership check is a statement after the lock, not part of it: under READ COMMITTED only a later statement sees the rows a waited-for transaction committed.
- An account and its membership are created in one transaction. An account left without its membership would be refused as "not a member" on every retry.
- A used invitation is not an error for a user who is already a member, so two concurrent accepts by one user both succeed.
- `AcceptOrgInvitation` reports whether it created the membership, and only then does the handler write the audit entry: two concurrent accepts leave one entry, and a member's role is not recorded as granted again.

- A request that leaves `active` false always deactivates the member, unless exempt or the sole owner. `UpdateSCIMUser` tries the whole update, and on a refusal repeats it in a further transaction without the refused attributes, because a unique violation has already aborted the first. The handler leaves out invalid PATCH operations and a missing `userName` in the same way, and each case is logged at info with the user's ID only.
- A body that cannot be decoded, an attribute named twice and an unreadable `active` stay 400 with `active: false` present: they leave open what was asked.
- A create with `active: false` ends with a deactivated membership whether it finds the member or creates them. The membership exists, so a later `active: true` through PUT, PATCH or POST activates it.
- A group PATCH sets the group's attributes once, before its member operations, so a 409 leaves the group and its members unchanged. An attribute the PATCH does not name keeps its value; a PUT without `externalId` clears it.
- A group `replace` of `members` with null, no value or a member whose value is no user ID gets 400: skipping such a member would remove everyone the request could not name. A group PUT with such a member gets the same answer before it changes anything. An `add` and a `remove` skip the member. Okta's documentation shows a group rename as a `replace` without a path whose value holds `id` and `displayName`, and a full membership push as a `replace` of path `members`; Entra ID's shows a path in every group operation.
- A deactivation locks the memberships of the org's active owners, in user ID order, before it counts them.
- A value PostgreSQL cannot store (SQLSTATE 22021 or 54000) is a refusal of that attribute; any other database error stays a 500 and applies nothing.
- `LinkSCIMUser` leaves the member one `externalId`, the one the create names, so the answer and later lookups agree. It looks the link up again under the membership lock: a create that waited for a PUT changing the `externalId` gets 409 and does not undo the change.
- An account disabled by a site admin counts as not wholly managed. The disable is an UPDATE of the account row, so the same lock orders it against a SCIM change.
- An `oidc:` identity of the org's own SSO connection counts as another identity. An exception for it would change nothing: linking one needs a signed-in user, who therefore has a password or another provider's identity, and nothing removes either.

## Gotchas discovered

- The body's `active` is read as `scimBool`, so PUT and POST accept "True" and "False" as PATCH does.
- `json.Unmarshal` reads null into a bool or string without an error, so `parseSCIMBool` decodes into pointers: null in a PATCH would otherwise deactivate the member.
- A nil map in `audit.Entry.NewState` is stored as JSON `null`; only a nil interface leaves the column NULL.
- `UpdatePasswordHash` takes the user's `token_version`; an account SCIM creates starts at 1.

- `"value": null` on a member removal stays a no-op, which `TestSCIMPatchGroup_MemberValueAccepted` pins (JSON v2 migration plan, Task 2.2). An absent value is the remove-all of RFC 7644 §3.5.2.2. The two are told apart by `len(op.Value) == 0`.
- Only one account can be site admin (unique index), so a test that needs a site admin moves the flag.

## Quality checks

- `go test ./internal/api -run '^TestSCIM.*$'` and `go test ./internal/store -run '^Test.*SCIM.*$'`: pass. The whole suite runs in CI on the pull request.
- Every store test of the SCIM user methods and of `AcceptOrgInvitation` fails when the rule it covers is taken out of the code (account, membership and invitation locks, RLS bypass, exemption, membership check, transaction boundary, letter case, expiry, used invitation).
- A 40-second mix of SCIM user, group, mapping, membership and invitation changes on the same few accounts from ten goroutines gave no deadlock.
- `golangci-lint run ./internal/api/... ./internal/store/...`: 0 issues.
- `security-review` skill: no failures.

## Merge with dev (2026-12-25)

The branch merged `origin/dev`, which had gained the provider-identity and name-length checks. They apply on every path of this branch:

- `CheckProviderUserID` (store) now guards every SCIM identity write and lookup: `LinkSCIMUser`, `CreateSCIMUser` and `setSCIMExternalID` refuse an `externalId` that identifies no one (blank, over 255 characters, or unstorable). The handler keeps its `scimValueProblem` and `scimExternalIDProblem` checks in `setSCIMUserAttribute` and `parseSCIMGroupOperation`, so a value that cannot be stored is a 400 before the store is reached, and a request that deactivates still leaves such a value out and deactivates.
- `CreateSCIMUser` now creates within the tier's member limit under the org's member-slot lock (`requireBelowTierLimit`, `limitedMemberSlots`), the same functions and lock `InviteToOrg` uses. The count includes deactivated members and pending invitations; reactivating a member or linking an existing one needs no free slot, as accepting an invitation does not. The handler's `checkSCIMMemberLimit`/`CountActiveOrgMembers` path is removed; the store is the one place the limit holds, so two concurrent creates cannot both pass.
- Addresses are trimmed (`store.TrimEmail`) wherever a SCIM method stores or compares one.
- `AcceptOrgInvitation` keeps the renamed sentinel `ErrInvitationAccepted` (was `ErrInvitationUsed`) to match dev's invitation-mail work.

A later merge brought in the active owner of every organization and one rule for the NUL character:

- A deactivation is refused through `lockMemberToTakeAway`, as a removal is, so an owner whose account is disabled does not count as active. The branch's own lock query and `ErrSCIMSoleOwner` are gone. `lockSCIMMembership` keeps the refusal with the membership, because a request about an exempt or already deactivated owner is answered without it.
- A NUL character in a SCIM body gets 400 before the values are read, with its place in the body. A PUT or PATCH of a user that deactivates applies in spite of one, and the store leaves the attribute as it is (`decodeSCIMBodyAllowingNUL`).
