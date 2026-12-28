# API key scope: route inventory reports every duplicate walked route

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the route inventory test

## What was built

| Change | Files | Description |
|---|---|---|
| Walk helper | `internal/api/key_scope_inventory_test.go` | `walkRouteKeys` collects chi.Walk's routes by method and normalised pattern and reports every route whose key was already seen, identical raw patterns included. `TestKeyScopeRouteInventory` fails on each report. |
| Regression test | `internal/api/key_scope_inventory_test.go` | `TestWalkRouteKeys_Duplicates` builds a router with a mounted `/orgs/{org_id}/watchlists` sub-router and a direct route on the API router that shadows it, once with the same walked pattern (`/orgs/{org_id}/watchlists/`) and once without the trailing slash. Both must produce one duplicate report. |

## Key implementation decisions

- The helper stays in the test file: only the inventory test needs it.

## Gotchas discovered

- The check skipped a duplicate key when chi.Walk reported the same raw pattern twice, so a direct route with the mount's exact walked pattern was merged into the mounted route and took its allow decision. Test first: the "same walked pattern" subtest failed with `duplicates = [], want one report naming GET /api/v1/orgs/{org_id}/watchlists` before the fix.
- The production router has no duplicate keys, so `TestKeyScopeRouteInventory` still passes.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestWalkRouteKeys_Duplicates|TestKeyScopeRouteInventory'`: 2 tests pass (2 subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
