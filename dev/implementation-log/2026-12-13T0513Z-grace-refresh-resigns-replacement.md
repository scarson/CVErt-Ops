# Grace refresh re-signs the replacement

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `1c0c3d37`
> **Design:** PLAN.md §7.1 refresh case 2, grace window (being rewritten by the coordinator; this entry describes the code)

## What was built

| Change | File | Description |
|---|---|---|
| Re-sign in the grace window | `internal/api/auth.go` | `refreshGrace` no longer calls `issueRefreshPair`. When the presented token's replacement B exists, is unused and matches the user's `token_version`, it returns a fresh access token and a refresh token re-signed for B (B's JTI, B's stored `expires_at` as `exp`, B's version). No row is consumed or stored. |
| Shared signing | `internal/api/auth.go` | `signRefreshCookies(ctx, user, jti, expiresAt, secret)` signs both tokens and builds the cookies, for the normal path and the grace path. `issueRefreshPair` computes one `expiresAt` and uses it for the JWT and the stored row. |
| Signing with a given expiry | `internal/auth/jwt.go` | `IssueRefreshTokenUntil(secret, userID, tokenVersion, jti, expiresAt)`; `IssueRefreshToken` calls it with `now + ttl`. |
| Tests | `internal/api/auth_test.go`, `internal/auth/jwt_test.go` | See below. |

## Why

Two tabs share one cookie jar. When the grace request consumed B into C, the browser could keep the winner's cookie for B, which was already used. The next refresh, about 15 minutes later, presented B outside the 60-second window and took the theft branch, which ends every session. Re-signing B gives both tabs a cookie for the same live token.

## Key implementation decisions

- **`authCookies` unchanged.** The refresh cookie's Max-Age stays at the full TTL. A re-signed B's JWT expires at most the window length earlier than that, and the server rejects an expired JWT, so the longer cookie lifetime has no effect.
- **The JWT `exp` is B's `expires_at` truncated to the second.** The repository does not change `jwt.TimePrecision`, so `NumericDate` truncates to seconds.
- **`TestRefreshGraceLosesConsumeRace` removed.** It tested a grace refresh losing its consume of B, which no longer happens. A grace re-sign takes no lock, so a racing consume of B cannot be ordered against it deterministically. `TestRefreshGraceWindow_ReplacementAlreadyConsumed` tests the end state of that race instead: with B consumed into C, A inside the window gets 401 without revocation, and B, which a grace answer may have handed out just before B was consumed, gets C re-signed.

## Tests

- `TestIssueRefreshTokenUntil`: `exp` equals the given time to the second; JTI, user, version and token type carried.
- `TestRefreshGraceWindow_ResignsReplacement`: the grace answer is a cookie for B with B's expiry and a fresh access token; B unused; no new row; a later refresh with that cookie takes the normal path and consumes B into C.
- `TestRefreshGraceWindow_ReplacementAlreadyConsumed`: described above.
- `TestRefreshConcurrentSameToken`: both responses name B; `A.replaced_by_jti = B`; B unused; exactly one new row; `token_version` unchanged.
- `TestRefreshLosesConsumeRace_TakesGracePath`: the loser re-signs X; X unused; no rows beyond X.
- `TestRefreshLosesConsumeRace_ReplacementUsed`, the theft tests and `TestRefresh_TokenReuse_EmitsSecurityEvent`: unchanged, passing.

## Quality checks

- Red: on the handler before this change, `_ResignsReplacement`, `_ReplacementAlreadyConsumed`, `TestRefreshConcurrentSameToken` and `_TakesGracePath` failed. In each, the grace answer named a new token instead of the replacement, the replacement was consumed, and an extra row existed; `_TakesGracePath` also had an `exp` 7 days out instead of X's stored expiry. `TestIssueRefreshTokenUntil` did not compile before the function existed.
- `go test ./internal/auth/ -count=1`: pass.
- `go test ./internal/api/ -run 'TestRefresh|TestLogout|TestChangePassword' -count=1`: 25 pass.
- `go test ./internal/api/ -run 'TestRefreshConcurrentSameToken$' -count=20`: 20 of 20 pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/auth/...`: 0 issues.
- Full suite not run.
