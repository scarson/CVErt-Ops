# API key scope: review fixes

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), section 2.3 (enforcement proven on every routing path)

## What was built

| Change | Files | Description |
|---|---|---|
| Huma path proof | `internal/api/key_scope_integration_test.go` | Subtest "huma operation outside the allow-list": registers a test-only huma operation `GET /scope-probe` with `requireAuthHuma` on the fixture server's huma API after `Handler()` built it. The watch key gets the key-scope 403; the member full key reaches the handler (204). The production route inventory builds its own server and never sees the probe. |
| Escaped CVE id | `internal/api/key_scope_integration_test.go` | The 404 must be the CVE handler's problem ("CVE not found"), not chi's plain-text 404, so the test shows the handler ran. |
| Created key scope | `internal/api/key_scope_integration_test.go` | The keys created through the API are checked to be `watch` and `full`. |
| Doc comments | `internal/api/middleware_auth.go`, `internal/api/server.go` | ABOUTME and `RequireAuthenticated` doc name the scope refusal and every context value set for API keys. `Handler` doc: call it once per Server; each call replaces `rootRouter`, and the scope check matches against the latest router. |

## Key implementation decisions

- **The probe is registered on the existing fixture**, with no requests in flight, rather than a second database setup.

## Gotchas discovered

- **Every production huma operation behind `requireAuthHuma` is allowed for watch keys**, so without the probe no test failed when the check was removed. Verified: with the scope check deleted from `tryAPIKeyAuth`, the probe subtest fails ("watch key on huma probe: got 204, want 403"); the file was then restored with `git checkout` and `git diff HEAD` showed no difference.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'KeyScope|RouteInventory|RootRouter|NormaliseRoutePattern|RequireAuthenticated'`: 23 top-level tests pass (32 including subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
