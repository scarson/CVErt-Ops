# Secret rotation, syslog forwarding, doctor checks and config reload

> **Date:** 2026-12-22
> **Branch:** `claude/operations-fixes`

## What was built

| Feature | Files | Description |
|---|---|---|
| Ending a previous JWT secret | `internal/config/reloadable.go`, `internal/api/middleware_auth.go`, `internal/auth/jwt.go` | A reload drops `JWT_SECRET_PREVIOUS` when the secrets file empties or removes it, and requests stop accepting tokens signed with it |
| Syslog delivery | `internal/secure/syslog.go`, `internal/config/syslog_addr.go` | A queue of 1,000 events and one delivery goroutine; TCP messages end with a line feed; reconnects with growing waits; an RFC 5424 header; CEF escaping by field kind, with the event's details in `cs2`; a counter for lost events |
| Doctor checks | `internal/doctor/checks.go`, `internal/ingest/scheduler.go` | RLS tables, and the views over them, come from the catalog, with FORCE (or `security_invoker`) required; feeds are judged by their own schedule; the SSRF check probes the webhook client |
| Reload of SMTP, syslog and log level | `internal/config/smtp.go`, `internal/api/smtp_config.go`, `cmd/cvert-ops/reload.go`, `internal/secure/writer.go` | Each email reads the settings once when it is sent; SIGHUP and the admin endpoint apply the same settings |
| Validation of settings | `internal/config/log_level.go`, `internal/config/reloadable.go`, `cmd/cvert-ops/main.go` | An unknown `LOG_LEVEL` is refused at startup and on a reload; a reload refuses a file with a line that is not `KEY=VALUE` or a port out of range |
| Configuration in force | `internal/api/admin_system.go` | `GET /admin/config` shows the reloaded settings, and whether a previous JWT secret or encryption key is loaded |
| Rollback and rotation documents | `docs/deployment/upgrading.md`, `docs/deployment/runbooks/`, `CLAUDE.md`, `AGENTS.md` | Commands that work as written |

## Key decisions

- **Line feed framing over octet counting.** RFC 6587 calls octet counting the more reliable method in general, because a message may contain a line feed. Here none can: JSON and CEF both escape it. Line-based collectors, such as Splunk TCP inputs, read the line feed form directly.
- **A full syslog queue drops the event that arrives.** Security events are also in the database, so memory stays bounded and requests never wait.
- **`security_events` is the only RLS exception.** Its `org_id` is optional context, and only site admins read it.
- **A feed is stale after two of its intervals plus an hour**, that is, after one whole missed run. Feeds that have never completed a run are a warning, so a new installation warns until its first runs end.
- **The standalone worker does not reload.** It has no secrets file reader; the runbook says to restart it.

- **Forwarded details are cut off at 1,000 bytes.** They can hold text a user chose (an API key's name has no length limit), and a message too long for a datagram would lose the event.
- **With the feed scheduler off, feed age is not judged.** Otherwise an installation that only bulk-imports would warn for good.

## Gotchas discovered

- **The current and the previous JWT secret must come from one read of the holder.** A reload between two reads can give a pair that refuses a token valid before and after it. `jwtVerifySecrets` returns both.
- **The golang-migrate CLI needs `x-multi-statement=true` in the database URL.** Without it Postgres runs a whole file in one implicit transaction, where `CREATE INDEX CONCURRENTLY` fails and leaves the version dirty.
- **CEF has no escape for a NUL,** and some collectors end a message at one, so control characters become spaces.

- **An empty, non-nil previous key verified tokens signed with the empty key.** `ParseAccessToken` tests the length, not nil.
- **A write to a TCP connection the collector has closed succeeds once.** The writer reads the connection to notice its end, otherwise the first event after a collector restart is lost.
- **A lock taken before the deferred recover defeats it.** `ReloadConfig` promises never to panic, so it takes its lock after arming the recovery.
- **The secrets file is read only on a reload.** A restart returns to the environment's values, so each rotation changes both.

## Quality checks

- **Race detector:** the reload, syslog and SMTP tests pass with `-race`
- **`golangci-lint run`** on the changed packages: 0 issues
- **`go build ./...`:** pass
