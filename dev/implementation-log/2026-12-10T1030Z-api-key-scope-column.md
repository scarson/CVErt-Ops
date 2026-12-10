# API key scope column

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), section 2.1 (data) and the migration task in section 3

## What was built

| Change | Files | Description |
|---|---|---|
| Migration 000067 | `migrations/000067_api_key_scope.up.sql`, `.down.sql` | `api_keys.scope text NOT NULL DEFAULT 'full'` with check constraint `api_keys_scope_check` (`scope IN ('full', 'watch')`). Existing keys become `full`. No index. The down file drops the constraint and the column. |
| Queries and generated code | `internal/store/queries/apikeys.sql`, `internal/store/generated/apikeys.sql.go`, `models.go` | `CreateAPIKey` inserts `scope`. `LookupAPIKey`, `LookupAPIKeyByHash` (both `SELECT *`) and `GetOrgAPIKey` return it in `generated.ApiKey`, and `ListOrgAPIKeys` returns it in its row type. |
| Store | `internal/store/apikey.go` | `Store.CreateAPIKey` takes a `scope` argument after `role`. Every caller passes `"full"`, including the create-key handler in `internal/api/apikeys.go`, until the handler accepts a scope from the request body. |
| Tests | `internal/store/apikey_test.go`, `migrations/api_key_scope_test.go` | A row inserted without a scope reads back `full` from all four read queries. Keys created with `full` and `watch` read back their scope. The constraint refuses `'admin'` through a raw UPDATE and through `CreateAPIKey`. The migration test runs down, up, up again and down, and checks that a key that existed before the up file becomes `full`. |

## Key implementation decisions

- **The check constraint is part of the column definition** (`ADD COLUMN IF NOT EXISTS ... CONSTRAINT api_keys_scope_check CHECK (...)`). A separate `ADD CONSTRAINT` statement failed when the up file ran a second time, because Postgres has no `ADD CONSTRAINT IF NOT EXISTS` for check constraints. In one statement, `IF NOT EXISTS` skips the column and the constraint together.
- **`scope` is the last column in `GetOrgAPIKey`'s select list.** With the columns in table order, sqlc keeps returning `generated.ApiKey`, so `Store.GetOrgAPIKey` keeps its return type.
- **The store does not validate the scope value.** The database constraint refuses unknown values. Validation with a 422 response belongs to the create-key handler, which a later step of the plan changes.

## Gotchas discovered

- **A semicolon in a migration comment breaks every database test** (`dev/implementation-pitfalls.md` DB-16, golang-migrate splits statements on every `;`). The first ABOUTME line of the up file had one. Every test failed at setup with `migrate up: migration failed in line 0: <text after the semicolon>`.

## Quality checks

- `go build ./...`: succeeds. `go vet ./internal/... ./migrations/`: clean.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/... ./migrations/...`: 0 issues.
- `go test ./internal/store/ -count=1 -run 'APIKey'`: 20 tests pass. With the two RLS session tests that create keys added, 23 pass.
- `go test ./migrations/ -count=1 -run 'TestAPIKeyScopeMigration|TestLatestVersion'`: 4 tests pass.
- `go test ./internal/api/ -count=1 -run 'APIKey|Whoami|TestAlertEvents_|TestOpenAPISecurity_|TestRequireSiteAdmin_|TestMFADoesNotApplyToAPIKeys|TestRequireOrgRole_'` (the tests whose files call `CreateAPIKey`): 74 top-level tests pass.
- Full suite: not run (plan section 4 runs it once before the pull request).
