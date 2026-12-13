# Grace refresh version mismatch test

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `6dd51246`
> **Follows:** `2026-12-13T0513Z-grace-refresh-resigns-replacement.md` (the grace path re-signs the replacement token instead of consuming it)

`TestRefreshGraceWindow_VersionMismatch` in `internal/api/auth_test.go` guards the check in `refreshGrace` that the replacement's `token_version` matches the user's. `signRefreshCookies` signs with the user's current version, so without the check a grace refresh after logout-all or a password change would hand out an access token valid at the new version. The test refreshes A into B, increments the user's `token_version` with `IncrementTokenVersion`, presents A inside the window, and expects 401 with no Set-Cookie header, no new row, B unused, and `token_version` incremented once (by the test). Mutation check: with the version check disabled, the test failed, answering 200 with access and refresh cookies carrying `tv: 2`; reverted with `git checkout`. `go test ./internal/api/ -run 'TestRefresh' -count=1`: 14 pass. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues. Full suite not run.
