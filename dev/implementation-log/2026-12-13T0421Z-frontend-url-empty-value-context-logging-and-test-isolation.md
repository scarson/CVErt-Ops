# Frontend URL: empty value, context logging and test isolation

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Code-review changes to `frontendURL`, the SPA URL builder the sign-in callbacks will use, and to two tests added with it.

## What was built

| Change | File | Description |
|---|---|---|
| Context | `internal/api/frontend_url.go` | `frontendURL(ctx context.Context, path string, query url.Values) string` logs an unparsable `FRONTEND_URL` with `slog.ErrorContext`, so the record carries the request's correlation. The fallback to the API's own origin stays. |
| Empty `FRONTEND_URL` | `internal/api/frontend_url.go` | An empty value is treated as `/`. Before, `""` joined with `/login` gave the relative address `login?continue=1`. Test `config.Config` literals that leave `FrontendURL` unset pass `""`. |
| Tests | `internal/api/frontend_url_test.go` | Table cases for `""` (root, `continue=1`, `error=account_disabled`); the `/login` cases failed first. The fallback test writes JSON logs into the race-safe `lockedLog` type, asserts exactly one record with the expected message, level `ERROR` and an `error` attribute, and its cleanup restores the `log` package's output and flags as well as the slog default. |
| Test comment | `internal/api/auth_mfa_test.go` | `TestRememberDeviceCookie_Path` states what it asserts: the cookie's path is `/api/v1/auth`, which covers the sign-in routes under it. |

## Gotchas

- `slog.SetDefault` with a handler other than the default one also redirects the `log` package's output and flags. Restoring the earlier slog default does not restore them, so a test that swaps the slog default must save and restore `log.Writer()` and `log.Flags()` too.

## Quality checks

- `go test ./internal/api/ -run 'TestFrontendURL|TestRememberDevice' -count=1`: pass, 21 test and subtest passes.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
