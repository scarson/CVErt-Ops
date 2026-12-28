# API key scope: watch keys stay bound to their org and their creator's role

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review follow-up: integration tests that the scope allow-list grants nothing past the org and RBAC checks

## What was built

| Change | Files | Description |
|---|---|---|
| Second org | `internal/api/key_scope_integration_test.go` | `TestKeyScope_WatchKeyLimitedToItsOrgAndCreatorRole/second_org_of_the_key's_creator`: the key's creator is also a member of a second org with a watchlist item. The watch key's GET items, POST item and GET watchlists in that org each get 403 "api key not valid for this organization" (not the key-scope problem), the refusal does not contain the item, and the item list is unchanged. |
| Demoted creator | same file | `.../creator_demoted_to_viewer`: the org owner demotes the creator to viewer through `PATCH /orgs/{org_id}/members/{user_id}`. The watch key still reads the watchlist and its items (200). POST item and PUT items get the RBAC 403 "forbidden", and the item list is unchanged. |
| Shared helpers | same file | `newFixtureMember` and `createKeyThroughAPI` replace the inline member and key setup in `TestKeyScope_ThroughServer`. `watchlistPackages` returns a watchlist's sorted package names. `assertForbiddenDetail` checks a 403 detail and that the refusal is not the key-scope one. |

## Key implementation decisions

- Real requests through the full server, on the same enterprise-tier fixture as `TestKeyScope_ThroughServer`, in a separate test so the demotion does not affect that test's subtests.
- The final check compares package names, not a count: with the role cap removed, the PUT replaced the one item with another and a count stayed at 1.

## Gotchas discovered

- These tests cover behaviour that already existed, so they passed on first run. Break-tests in `internal/api/middleware_rbac.go`, each restored with `git checkout` afterwards and confirmed by `git status`: with the cross-org key check disabled, the second-org subtest failed (200 with the second org's items, 201 on add, 2 items). With the effective role raised to the key's role (`max(capToKeyRole(...), parseRole(apiKeyRole))`), the demotion subtest failed (201 on add, 200 on PUT, packages `["lodash"]`).

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestKeyScope_ThroughServer|TestKeyScope_WatchKeyLimitedToItsOrgAndCreatorRole'`: 2 tests pass (9 subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
