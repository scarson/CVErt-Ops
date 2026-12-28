# Caller helper for API tests, piloted on orgs tests

## What was built

| Item | Description |
|---|---|
| `internal/api/testserver_test.go` | `firstUser` creates the first user as registration does (user, site-admin promotion, bootstrap org it owns) and `user` a later user without an org; both sign an access token as login does (the server's secret, the user's current token version, `accessTokenTTL`) without running Argon2 |
| `internal/api/orgs_test.go` | 48 of the 51 tests use the caller helpers instead of registering and logging in over HTTP; `TestCreateOrg_Success` keeps the real flow because it asserts the login response; `TestCreateOrg_Unauthenticated` and `TestGetInvitation_NotFound` need no caller |

This is commit 2 of the API-U4a pilot.

## Key implementation decisions

- **The caller's IDs are strings, as the registration response carries them.** The tests compare and build paths from `UserID` and `OrgID` strings throughout, so string fields keep every assertion unchanged.
- **The conversion is mechanical:** each registration becomes `firstUser` (the first in a test) or `user`, and each login's three lines become the caller's token. No test in the file changes a user's token version between creation and its original login, so signing at creation is equivalent.

## Quality checks

- **Targeted runs:** the 51 `orgs_test.go` tests (58 cases) and the 12 external callers (37 cases) pass; both case sets are the same as at the base.
