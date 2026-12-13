# Provider sign-in fixtures issue pending tokens and record events

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). The GitHub, Google and OIDC callbacks will apply the MFA steps of password sign-in and write login security events; their test fixtures must support both before the tests for that behaviour are written.

## What was built

| Change | File | Description |
|---|---|---|
| GitHub fixtures | `internal/api/oauth_github_test.go` | `newGitHubTestServer` and the invite-only server in `TestGitHubCallback_InviteOnlyRejectsNewUser` set `MFAPendingTokenTTL` (5 minutes) and `SSOEncryptionKey`, and pass a real `secure.EventWriter`. |
| Google fixtures | `internal/api/oauth_google_test.go` | The same for `newGoogleTestServer` and the invite-only server in `TestGoogleCallback_InviteOnlyRejectsNewUser`. |
| OIDC fixture | `internal/api/oauth_oidc_test.go` | The same for `newOIDCTestServer`, which keeps FRONTEND_URL unset (redirects to the API's own origin). |
| Shared key | `internal/api/auth_mfa_test.go` | `testSSOEncryptionKey`, the 64-hex-character key `newMFAServer` and `newMFAServerWithEvents` already used, is now a constant used by all five fixtures. |

## Key decisions

- The fixtures build `config.Config` literals, which get no environment defaults. Without these fields a pending token would expire at once (`MFAPendingTokenTTL` 0), GitHub and Google could not decrypt a TOTP secret, and no security event would be written.
- The fixture signatures are unchanged. Tests read the writer as `srv.eventWriter` and pass it to `flushAndQueryEvents` (`internal/api/auth_mfa_test.go`), which stops the writer to wait for its asynchronous writes.

## Quality checks

- `go test ./internal/api/ -run 'TestGitHub|TestGoogle|TestOIDC|TestIdentityLinking|TestAudit_IdentityLinking' -count=1`: pass, 40 test passes.
- `go vet ./internal/api/`: clean.
