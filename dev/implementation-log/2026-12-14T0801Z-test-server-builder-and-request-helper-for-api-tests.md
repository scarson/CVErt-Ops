# Test server builder and request helper for API tests

## What was built

| Item | Description |
|---|---|
| `internal/api/testserver_test.go` | `newTestServer` (one server builder over a test database, with config options and a checked `NewServer` error) and `doAuthed` (one request helper: session cookie when a token is given, JSON content type when a body is given, the CSRF header for every method but GET and HEAD, checked errors) |
| `internal/api/orgs_test.go` | The 15 request helpers are one call to `doAuthed` each, with unchanged signatures (six of them are called from other test files); the 50 tests use `newTestServer`; `TestCreateInvitation_EmailFailureDoesNotBlock` replaces the whole config through an option, keeping its exact values |
| `dev/plans/2026-12-14-test-audit-api-u4a-plan.md` | Plan for the API-U4a pilot of the 2026-12-14 test-suite audit |

This is commit 1 of the pilot: every test still registers and logs in over HTTP, so the next commit's caller helper can be measured on its own.

## Key implementation decisions

- **The email-failure test's option replaces the whole config.** The builder's defaults add an MFA pending-token TTL and an SSO key that the test did not set; replacing the config keeps the fixture the same, so this commit is a clean control for the timing comparison.
- **A request with an empty token now sends no cookie.** The helpers used to send an empty `access_token` cookie. No call in this package passes an empty token to these helpers, and both forms are refused with 401.

## Quality checks

- **Targeted runs:** the 51 `orgs_test.go` tests (58 cases) and the 12 external callers of the shared helpers (37 cases) pass; both case sets are the same as at the base.
- **Review:** plan reviewed by the Astra collaborator (one round, findings applied).
