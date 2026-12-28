# Account emails ignore letter case

> **Date:** 2026-12-22
> **Branch:** `claude/email-case-insensitive`

## What was built

| Feature | Files | Description |
|---|---|---|
| One account per address in any case | `migrations/000075_users_email_case_insensitive.*.sql` | `users_email_lower_uq`, unique on `lower(email)`, replaces `users_email_uq` on `email`. |
| Lookups by email | `internal/store/queries/auth.sql` | `GetUserByEmail` and the three lockout queries compare `lower()` of both sides. |
| Lockout | `internal/api/lockout.go` | The manager passes the address as typed; Postgres folds it. |
| Wait time of a locked account | `internal/api/lockout.go` | The 429 of sign-in and MFA verification carries `Retry-After`. |
| Other waits | `internal/api/ratelimit.go`, `auth_mfa.go`, `auth_email_verification.go` | The per-IP 429 of the sign-in handlers carries `Retry-After: 60`, and the hourly mail limits 3600. |
| Security event filter | `internal/store/security_events.go` | `actor_email` ignores case, because sign-in events hold the address as typed. |

## Key implementation decisions

- **The stored address keeps its case.** The case-insensitive form costs one index and `lower()` in four queries, and changes no stored address. Storing addresses in lower case would need the same collision check, a rewrite of existing rows, and a conversion on each write path (registration, GitHub, Google, SCIM create, PUT and PATCH).
- **Only SQL folds.** Go's `strings.ToLower` turns `İ` (U+0130) into two code points and Postgres (`en_US.utf8`) turns it into `i`. With the index and the lookups folding in the same database, the two cannot disagree.
- **Two comparisons stay in Go**, both with `strings.EqualFold`: the invitation acceptance check and the SCIM `userName` filter. Neither finds an account to sign in to. Acceptance also needs the invitation's secret token, and the filter reads only members of the caller's own org.
- **SCIM create matches `userName` whatever its letter case**, as RFC 7643 defines the attribute.
- **The migration checks for collisions first.** The migrate command splits files on semicolons, so a `DO` block with `RAISE EXCEPTION` is not possible. A cast to integer that is evaluated only when a collision exists puts the explanation in the error. It names account IDs, not addresses, because it is logged.

## Gotchas discovered

- **An expression index is not a key index.** PostgreSQL takes `FOR UPDATE` on a row only when an `UPDATE` changes a column of a unique index on plain columns. With the index on `lower(email)`, an email change takes `FOR NO KEY UPDATE`, so it no longer blocks the foreign-key checks of session inserts. Checked on `postgres:18-alpine` with `FOR KEY SHARE NOWAIT` against both indexes; the lock comment on `RefreshBrowserSession` states it.
- **A failed concurrent build leaves an invalid index that `IF NOT EXISTS` accepts.** Each direction drops the index it is about to build, and the round-trip test starts each one from an invalid index.
- **The collision message is logged once.** golang-migrate marks version 75 dirty, so later starts log only `Dirty database version 75`. The upgrade guide says so. Its steps were run on `postgres:18-alpine` through `cvert-ops migrate` and the migrate CLI (with `x-multi-statement=true`), also after a collision that was only partly resolved and after the migrator was killed during the index build.
- **Migration 000074 must reach `dev` first.** golang-migrate runs only versions above the recorded one, so a database at 75 would never run 74.

## Quality checks

- **go build ./..., go vet (changed packages):** clean
- **golangci-lint (internal/api, internal/store, migrations):** 0 issues
- **Tests:** `internal/store`, `internal/api`, `migrations`, `internal/secure` and `cmd/cvert-ops` each run in full: ok
