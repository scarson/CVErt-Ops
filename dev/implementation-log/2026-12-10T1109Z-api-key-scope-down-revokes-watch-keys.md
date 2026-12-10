# API key scope: down migration revokes watch keys

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the `api_keys.scope` migration

## What was built

| Change | Files | Description |
|---|---|---|
| Revoke on down | `migrations/000067_api_key_scope.down.sql` | Before the scope constraint and column are dropped, every live watch key gets `revoked_at = now()`. A binary without scope enforcement would otherwise accept a watch key as a full key with its role's access. Live full keys are not touched. |
| Migration test | `migrations/api_key_scope_test.go` | Inserts a live watch key and a live full key, runs down: the watch key is revoked, the full key is not. Runs down a second time with the column already gone, then up: the watch key stays revoked and the full key stays live. |

## Key implementation decisions

- **No DO block.** golang-migrate runs with `MultiStatementEnabled: true` and splits the file on every semicolon, including inside comments and dollar-quoted bodies (implementation-pitfalls.md DB-16 — semicolons in comments break the statement splitter), so a PL/pgSQL body would be cut apart. Migrations 000029 and 000040 note the same limit.
- **Safe to run twice:** the file starts with `ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'full'`. When the column is already gone, this puts back a column in which every key is `full`, so the `UPDATE` revokes nothing and the `DROP COLUMN` removes it again. With a constant default the add is a catalog change only. When the column exists, the add is skipped.
- Each statement runs in autocommit. If a later statement failed, the watch keys would already be revoked, which is the safe direction.

## Gotchas discovered

- None.

## Quality checks

- Test first: before the down file changed, `TestAPIKeyScopeMigration` failed with "watch key after down: revoked = false, want true" and "watch key after down then up: revoked = false, want true".
- `go test ./migrations/ -count=1 -run 'APIKeyScope'`: 1 test passes.
- `golangci-lint run --allow-parallel-runners ./migrations/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
