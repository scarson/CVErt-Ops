# Grace refresh test coverage

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `fb40bb98`
> **Follows:** `2026-12-13T0513Z-grace-refresh-resigns-replacement.md` (the grace path re-signs the replacement token instead of consuming it)

## What was built

| Change | File | Description |
|---|---|---|
| Repeated grace requests | `internal/api/auth_test.go` | `TestRefreshGraceWindow_ResignsReplacement` presents A three times inside the window. After each request A's and B's rows must be unchanged in every column (`assertRefreshTokenRow`), the set of the user's refresh token JTIs must be unchanged, and the cookie must name B with B's expiry. |
| Key rotation | `internal/api/auth_test.go` | `TestRefreshGraceWindow_AcrossKeyRotation`: A and B are signed with the test secret. A second server on the same database signs with a new secret and keeps the old one as `JWTSecretPrevious`. It accepts A inside the window, and the re-signed refresh and access cookies verify with the new secret alone and carry B's JTI, expiry and version. `newRegisterServerWithSecrets` builds that server; `newRegisterServer` calls it. No production change was needed. |
| Access token claims | `internal/api/auth_test.go` | `assertRefreshCookieFor` (now a wrapper of `assertRefreshCookieSignedFor`, which takes the verifying secret) also requires the access token's `tv` to equal the stored row's and the user's, and `exp - iat` to equal `accessTokenTTL`. |

## Correction to the earlier entry

`2026-12-13T0513Z-grace-refresh-resigns-replacement.md` says a re-signed B's JWT expires at most the window length before its cookie. That bound is too precise: `exp` is truncated to the second and the response takes time to arrive. The accurate statement: the refresh cookie's Max-Age is the full TTL, so the cookie may stay in the browser after the JWT's `exp`, and the server accepts it only until `exp`.

## Quality checks

Mutation checks, each made in `internal/api/auth.go`, run, and reverted with `git checkout`:
- Grace path calls `MarkRefreshTokenUsed(A, B)` before signing (touches A's `used_at`): `_ResignsReplacement` failed on A's row after each of the three grace requests.
- Access token signed with `accessTokenTTL + 1m`: `_ResignsReplacement` (three times) and `TestRefreshConcurrentSameToken` (twice) failed on `exp - iat`.
- Access token signed with the user's version + 1: `_ResignsReplacement` failed on `tv = 2, want 1`, three times.
- `signRefreshCookies` signs with the previous secret when one is set: `_AcrossKeyRotation` failed with an invalid signature under the new secret.

Runs:
- `go test ./internal/api/ -run 'TestRefresh|TestLogout' -count=1`: 17 pass.
- `go test ./internal/auth/ -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/auth/...`: 0 issues.
- Full suite not run.
