# Plan for the Google OAuth tests on the shared Google mock

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u7-mock-google-plan.md` | API-U7. The 11 Google OAuth tests in `oauth_google_test.go` that build the package's own fake (an RSA 2048 key each) use `testutil.NewMockGoogle` (PR #418), which shares one key per binary. `newGoogleTestServer` is split into `newGoogleTestServerAt(t, db, issuerURL)` plus a wrapper. The fake and the wrapper stay for the one caller in `provider_sign_in_test.go`, which PR #409 holds, until #409 merges. Phase 1 is claimed. |

## Key decisions

- **Plan review:** one Astra round (turn 23). It found the claim break unbuildable: `NewMockGoogle` sets its identity through an unexported option, and `WithClaims` refuses identity claims. The break instead tampers the nonce, as `TestGoogleCallback_NonceMismatch` does. It also corrected the saving to ten RSA generations and noted that `TestGoogleCallback_InviteOnlyRejectsNewUser` keeps its own server.

## Quality checks

- Docs only.
