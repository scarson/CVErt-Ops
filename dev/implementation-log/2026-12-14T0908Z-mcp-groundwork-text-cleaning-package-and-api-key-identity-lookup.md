# MCP groundwork: text cleaning package and API key identity lookup

> **Date:** 2026-12-14
> **Commits:** `9bab1633`..`d6655bb0` on `refactor/key-identity-and-text-cleaning`
> **Plan:** `dev/plans/2026-12-14-mcp-http-read-only-plan.md`, section "Three pull requests" (the groundwork row); brief `docs/handoffs/2026-12-14-agent-access/mcp-groundwork-brief.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| `internal/textclean` | `internal/textclean/sanitize.go`, `sanitize_test.go` (moved from `internal/ai` with `git mv`) | `Sanitize` keeps its name, signature and behaviour, the unhandled nested-bracket case included. The package imports only the standard library. `buildSummaryInput` in `internal/api/ai.go` calls `textclean.Sanitize`. The layout lists in `CLAUDE.md`, `AGENTS.md`, `README.md` and `PLAN.md` section 19.6, and the file reference in implementation-pitfalls ARCH-13 (indirect prompt injection through CVE descriptions), name the package. |
| API key identity lookup | `internal/api/whoami.go`, `internal/api/whoami_test.go` | `(*Server).lookupAPIKeyIdentity(ctx) (*apiKeyIdentity, error)`. Found: user, key and org IDs, key role and scope from the context and the creator's membership role as stored, the effective `Role`, and the `callerOrg` whoami returns (suspension flag, rate limit). Errors: `errNoAPIKeyContext` (checked before any store read), `errAPIKeyIdentityUnavailable` (membership missing or deactivated, or org deleted), anything else is a wrapped store or tier resolution failure. `whoamiForAPIKey` calls it and keeps the rate-limit charge, `GetOrgAPIKey`, its responses and log lines. |

## Key implementation decisions

- **Sentinel errors, not an outcome enum** — the package already declares `errPermissionDenied`, `errCheckSlotsBusy` and similar; a caller switches on `errors.Is` and treats any other non-nil error as a lookup failure.
- **`describeOrg` returns `*orgMembership`** — the org description, the typed role and the stored membership role from one computation, so `Role` and `Org.Role` cannot disagree. The session path appends `membership.org` and is otherwise unchanged.
- **No strict role check** — the lookup reports stored role strings unaltered; the endpoint pull request judges them.
- **The lookup-failure log line** — the lookup returns nil on failure, so whoami reads the org and key IDs from the request context and logs `whoami: describe key org` with `org_id` and `key_id` attributes. The wrapped error (`describe API key org: ...`) does not repeat them. whoami runs outside the org RBAC middleware, so nothing else puts the org on that line.
- **Stored membership role** — a subtest stores an unknown membership role with a direct SQL update and checks that `MemberRole` comes back as that string, with the effective role viewer.

## Quality checks

- **go vet** `./internal/ai/ ./internal/textclean/ ./internal/api/`: clean.
- **golangci-lint** `--allow-parallel-runners ./internal/ai/... ./internal/textclean/... ./internal/api/...`: 0 issues.
- **go list -deps ./internal/textclean/**: the only `github.com/scarson/cvert-ops` package listed is `internal/textclean` itself.
- **Tests:** `go test -count=1 ./internal/textclean/` passes. Database-free invocation in `internal/api` (the no-key-context test with 13 subtests, `TestBuildSummaryInput_SanitizesDescription`, `TestOpenAPISpec` with no drift, `TestOpenAPISpec_MatchesRoutes`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`) passes with no container. Database invocation (`TestLookupAPIKeyIdentity` with 10 subtests, the five `TestWhoami_APIKey...` tests, `TestWhoami_Session`, `TestOrgSuspension_APIKeyRefusedOnEveryRoute`, `TestOrgSuspension_SessionIdentityShowsSuspendedOrg`, and `TestKeyScope_ThroughServer/watch_key_on_allowed_routes`) passes. Both new tests failed first against a stub that returned "not implemented".
