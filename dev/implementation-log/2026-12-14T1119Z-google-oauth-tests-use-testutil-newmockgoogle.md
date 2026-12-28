# Google OAuth tests use testutil.NewMockGoogle

## What was built

| Item | Description |
|---|---|
| 11 tests in `internal/api/oauth_google_test.go` | Build their mock with `testutil.NewMockGoogle(t)` (PR #418) instead of the file's `newGoogleMockServer`, use `googleMock.Server.URL` and `googleMock.SetNonce`, and get their server from `newGoogleTestServerAt(t, db, googleMock.Server.URL)`. `TestGoogleCallback_InviteOnlyRejectsNewUser` keeps its own invite-only server setup; only its mock changed. Assertions unchanged. |
| `newGoogleTestServerAt(t, db, issuerURL)` | The server builder, now taking the mock issuer's URL. |
| `newGoogleTestServer(t, db, googleMock)` | A one-line wrapper over it for the package's own fake. `newGoogleSignIn` in `provider_sign_in_test.go` uses the fake and this wrapper, and PR #409 holds that file, so both stay until #409 merges; then a follow-up deletes them. |

## Key decisions

- **Structural saving.** Eleven per-test RSA 2048 key generations become one shared generation per binary, saving ten in a run. In the selected tests, 23 generations become 13: the 6 held Google provider subtests and the 6 generic OIDC provider subtests are unchanged.
- **Same contract.** `NewMockGoogle` serves the same discovery, JWKS, kid and ID-token claims as the fake (contract test `internal/testutil/mock_oidc_test.go:313-348`). Only its access-token literal differs, and no test reads it.

## Quality checks

- **Selection** (`api-u7-names.txt`, 20 names, 38 cases): the 12 Google tests, the 7 provider sign-in tests (unchanged; they share the builder) and the control `TestRoleRecompute_SingleGroup`.
- **Before** (`api-u7-before`, 11:18:08Z) and **after** (`api-u7-after`, 11:19:00Z): `STATUS: PASS`, `CASES: 38 (pass 38, fail 0, skip 0)`; `diff-cases` SAME. Package 5.44 s → 4.91 s. The control took 4.44 s → 4.04 s, so the host was a little quicker too; the difference is not attributed to the key generations.
- **Break** (`api-u7-break-claim`): `TestGoogleCallback_NewUser`'s mock given the wrong nonce claim (`SetNonce("tampered-nonce-value")`) → `oauth_google_test.go:294: status = 400, want 302`, then no session cookies and no user created (`:297,311,314,323`). Restored with `sed` on the same line.
- `go vet ./internal/api/`: clean.
