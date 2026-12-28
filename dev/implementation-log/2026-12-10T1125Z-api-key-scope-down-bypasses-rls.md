# API key scope: the down migration's revocation runs past row level security

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), review fix to the `api_keys.scope` down migration

## What was built

| Change | Files | Description |
|---|---|---|
| Bypass setting | `migrations/000067_api_key_scope.down.sql` | `SET app.bypass_rls = 'on'` before the revocation `UPDATE` and `RESET app.bypass_rls` right after it, following migration 000056 (scrub channel headers from the audit log). `api_keys` has FORCE ROW LEVEL SECURITY (migration 000008), so a migrate role that owns the table but is not a superuser matched no rows and the rollback left watch keys live. |
| Table-owner runner | `migrations/scrub_channel_headers_test.go` | `applyScrubAsTableOwner` became `runMigrationFileAsTableOwner(t, ctx, db, name, table)`: it gives the table to a new `NOSUPERUSER NOBYPASSRLS` role and runs the file on one connection as that role through `runMigrationFile`. The scrub test calls it with `audit_log`. |
| Shared runner | `migrations/alert_events_feed_seq_test.go` | `runMigrationFile` takes a `migrationExecer` (a `*sql.DB` or a `*sql.Conn`), so the table-owner runner reuses its statement loop. |
| Test | `migrations/api_key_scope_test.go` | The down that must revoke the live watch key runs as a non-superuser owner of `api_keys`. |

## Key implementation decisions

- The `api_keys` policy (rewritten by migration 000051 — RLS policies tolerate an empty `app.org_id`) passes a row when `current_setting('app.bypass_rls', TRUE) = 'on'`, so the session setting lets the owner's `UPDATE` see every row.
- The `SET` is session-scoped, not `SET LOCAL`: the migrate command runs each statement in autocommit.
- The reset comes right after the `UPDATE`, the only statement that reads rows, rather than at the end of the file as in 000056. The `ALTER TABLE` statements do not need it.

## Gotchas discovered

- Test first: run as the non-superuser owner without the setting, `TestAPIKeyScopeMigration` failed with "watch key after down: revoked = false, want true".

## Quality checks

- `go test ./migrations/ -count=1 -run 'APIKeyScope|ScrubChannelHeaders|AlertEventsFeedSeq'`: 3 tests pass.
- `golangci-lint run --allow-parallel-runners ./migrations/...`: 0 issues.
- Full suite: not run (plan section 4 runs it once before the pull request).
