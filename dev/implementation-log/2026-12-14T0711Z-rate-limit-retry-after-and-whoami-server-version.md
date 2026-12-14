# Rate limit Retry-After and whoami server version

> **Date:** 2026-12-14
> **Commits:** `f5943548`..`8f278785` on `fix/rate-limit-retry-after-and-server-version`

## What was built

| Feature | Files | Description |
|---|---|---|
| Retry-After from the token bucket | `internal/api/org_ratelimit.go`, `internal/api/middleware_tier.go` | The org rate limit's 429 sends the whole seconds, rounded up and at least 1, until the org's bucket holds one token, in place of a fixed 60. |
| Org rate limit problem type | `internal/api/middleware_tier.go` | The same 429 has problem type `urn:cvert:error:rate_limited`, so a client can tell the org's shared request budget from the daily AI quota and the replay limit. |
| whoami server version | `internal/api/whoami.go`, `internal/api/openapi_spec.go` | `GET /api/v1/whoami` returns `server.version` for both principals: the build version the server receives in `ServerDeps.VersionInfo`, or `dev`. |
| Image build version | `docker/Dockerfile` | `ARG VERSION=dev` is passed to the linker as `-X main.version`. |

## Key implementation decisions

- **The wait is read in the same lock as the refusal** — `orgRateLimiter.Allow` returns `(allowed, wait)`. On a refusal it reads `rate.Limiter.TokensAt(now)` at the injected clock, which spends and reserves nothing. `golang.org/x/time/rate` v0.16.0 changes no limiter state on a refused `AllowN`, so refusals do not push the next allowed time further out; a unit test covers this.
- **A rate of zero or less gets Retry-After 60** — a tier override can set `api_rate_limit` to 0 or a negative value. That bucket never refills, so no wait makes a request allowed; `Allow` returns `rate.InfDuration` and the header falls back to 60 seconds.
- **No new `ServerDeps` field** — the server already received the build version through `ServerDeps.VersionInfo` (used by `/api/v1/admin/version`), so whoami reads that and defaults to `dev` when it is empty.

## Gotchas discovered

- **The binary has no version output** — `cvert-ops` has no `version` subcommand or `--version` flag, so the `-X main.version` linker path was checked by building with a unique probe value and finding it in the binary, with a control build using a misspelled path (`main.Version`) that does not contain it.
- **Compose does not pass the build argument** — `docker/compose.yml` (`migrate` and `app` services, `build:`) and the CI smoke test (`docker/smoke-test.sh`, `compose up --build`) build the image without `VERSION`, so those images still report `dev`.

## Quality checks

- **golangci-lint (`./internal/api/... ./cmd/cvert-ops/...`):** 0 issues.
- **Tests:** 13 named tests pass; the 8 among them with new or changed assertions failed against compiling stubs first. They are the six `TestOrgRateLimiter_*` tests, `TestOrgRateLimitMiddleware_BurstCapped`, `TestOrgRateLimitMiddleware_RetryAfterIsWaitForOneToken`, `TestRetryAfterSeconds`, `TestServerVersion_DefaultsToDev` (no database), and `TestWhoami_APIKey`, `TestWhoami_Session`, `TestWhoami_APIKeyCountsAgainstOrgRateLimit` (database). Guards `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestResponseEncoding` pass. The full suite was not run.
