# Secret rotation, syslog forwarding, doctor checks and config reload

> **Date:** 2026-12-22
> **Branch:** `claude/operations-fixes`

## What was built

| Feature | Files | Description |
|---|---|---|
| Ending a previous JWT secret | `internal/config/reloadable.go`, `internal/api/middleware_auth.go`, `internal/auth/jwt.go` | A reload drops `JWT_SECRET_PREVIOUS` when the secrets file empties or removes it, and requests stop accepting tokens signed with it |
| Syslog delivery | `internal/secure/syslog.go`, `internal/config/syslog_addr.go` | A queue of 1,000 events and one delivery goroutine; TCP messages end with a line feed; reconnects with growing waits; CEF escaping by field kind; a counter for lost events |
| Doctor checks | `internal/doctor/checks.go`, `internal/ingest/scheduler.go` | RLS tables come from the catalog, with FORCE required; feeds are judged by their own schedule; the SSRF check probes the webhook client |
| Reload of SMTP, syslog and log level | `internal/config/smtp.go`, `internal/api/smtp_config.go`, `cmd/cvert-ops/reload.go`, `internal/secure/writer.go` | Each email reads the settings once when it is sent; SIGHUP and the admin endpoint apply the same settings |

## Key decisions

- **Line feed framing over octet counting.** RFC 6587 calls octet counting the more reliable method in general, because a message may contain a line feed. Here none can: JSON and CEF both escape it. Line-based collectors, such as Splunk TCP inputs, read the line feed form directly.
- **A full syslog queue drops the event that arrives.** Security events are also in the database, so memory stays bounded and requests never wait.
- **`security_events` is the only RLS exception.** Its `org_id` is optional context, and only site admins read it.
- **A feed is stale after two of its intervals plus an hour**, that is, after one whole missed run. Feeds that have never completed a run are a warning, so a new installation warns until its first runs end.
- **The standalone worker does not reload.** It has no secrets file reader; the runbook says to restart it.

## Gotchas discovered

- **An empty, non-nil previous key verified tokens signed with the empty key.** `ParseAccessToken` tests the length, not nil.
- **A write to a TCP connection the collector has closed succeeds once.** The writer reads the connection to notice its end, otherwise the first event after a collector restart is lost.
- **A lock taken before the deferred recover defeats it.** `ReloadConfig` promises never to panic, so it takes its lock after arming the recovery.
- **The secrets file is read only on a reload.** A restart returns to the environment's values, so each rotation changes both.

## Quality checks

- **Race detector:** the reload, syslog and SMTP tests pass with `-race`
- **`golangci-lint run`** on the changed packages: 0 issues
- **`go build ./...`:** pass
