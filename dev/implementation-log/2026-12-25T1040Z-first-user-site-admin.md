# Registration makes only the installation's first user site admin

> **Date:** 2026-12-25
> **Branch:** `claude/first-site-admin`

## What was built

| Feature | Files | Description |
|---|---|---|
| One first-user rule for every sign-up | `internal/store/auth.go` (`SignUpUser`), `internal/store/queries/auth.sql` | Password registration, GitHub and Google create the user with `SignUpUser`. A user is the installation's first only if no user row exists before it. The first user owns a new org, and is site admin if it has a password (PLAN.md §7.3). |
| Invite-only mode decided in the database | `SignUp.FirstUserOnly`, `internal/api/auth.go` | In invite-only mode the `SignUpUser` statement creates nothing if a user exists, and registration answers its 403. The earlier count of users stays, so a refused registration hashes no password. |
| Provider identity in the sign-up's transaction | `SignUp.Provider`, `internal/api/oauth_github.go`, `oauth_google.go` | A sign-up through GitHub or Google writes the user, its identity, the role and the org together. |

## Key implementation decisions

- **One statement decides and creates.** The `SignUpUser` query inserts the user and sets `is_site_admin` from "no user exists" in one statement. It runs after `LockSignUp`, the transaction advisory lock that serializes sign-ups, so of several concurrent sign-ups exactly one is first.
- **User, role and org are one transaction.** If the org cannot be written, the sign-up fails with 500 and leaves no user, so the next attempt is again the first. In invite-only mode this keeps the first registration open.
- **The lock relies on READ COMMITTED,** the default of `withBypassTx`: the insert sees what the lock's last holder committed.
- **GitHub and Google create no user in invite-only mode,** also on an empty database (PLAN.md §7.2), so their callbacks never sign a person up there.
- **An identity linked to another user meanwhile** refuses the sign-up (`ErrProviderIdentityTaken`, 409). The next sign-in through that account finds its user.
- **Any user row counts:** disabled users, users created by SCIM, and users who never held the role. Clearing or moving the role with SQL (`docs/deployment/getting-started.md` §5) therefore gives it to no later registrant. No code deletes user rows. If an operator empties the `users` table by hand, the next user is the first again, the rule invite-only mode uses too.
- **SCIM keeps `CreateUser`,** which never sets `is_site_admin`. Invitations and SSO sign-in create no users.
- **Tests that need a site admin** call `testutil.TestDB.SetFirstSiteAdmin`, which sets the role with SQL as an operator does. The store has no method that grants the role to an existing user.

## Quality checks

- **go build ./...:** clean
- **golangci-lint** on `internal/api`, `internal/store`, `internal/testutil`: 0 issues
- **Tests:** `TestSignUpUser*` (store) and the registration, provider, admin, audit and SCIM tests (api) pass, and so does all of `internal/testutil`. The deliberate breaks of the code are listed in the pull request.
- **security-review skill** on the diff: no failures
