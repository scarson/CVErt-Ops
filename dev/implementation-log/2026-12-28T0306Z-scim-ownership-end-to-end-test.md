# End-to-end test of SCIM account ownership

> **Date:** 2026-12-28
> **Branch:** `claude/scim-ownership-end-to-end`

`internal/api/scim_account_takeover_test.go` drives create, rename and password reset through the HTTP server, for the rules of `2026-12-22T1449Z-scim-account-ownership.md`. An organization's SCIM configuration cannot reach an account that is not its member, whether that is an ordinary account, a site admin or one with MFA. It cannot change the email of an account it created once the person has a password of their own.

Both tests fail when the store's refusals (`ErrSCIMAccountNotMember`, `ErrSCIMAccountNotManaged`) are taken out.
