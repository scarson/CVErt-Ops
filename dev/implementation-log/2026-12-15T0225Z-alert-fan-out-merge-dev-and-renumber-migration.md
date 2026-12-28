# Alert fan-out: merge of dev, and the payload migration renumbered

> **Date:** 2026-12-15
> **Commits:** `5ba97b09` (merge of `origin/dev`) on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md` (Deviations: "Task 1: the migration is `000074`"). The merge brings in dev's browser sessions (PR #409), the outbound client timeout rename, and the database-clock timing fix for `TestDryRun_StatementTimeoutAnswersTimeLimit` (PR #500).

## What was built

| Change | Files | Description |
|---|---|---|
| Migration number | `migrations/000074_alert_events_fanout_payload.{up,down}.sql`, `migrations/alert_events_fanout_payload_test.go`, `PLAN.md` (§11.2 upgrade paragraph, Appendix A migration list), `dev/implementation-pitfalls.md` NOTIFY-27 | Dev's browser-session migrations hold 000071 to 000073, so the fan-out payload migration, written as 000071, is now 000074. The files are unchanged apart from their names |
| Conflict resolution | `internal/notify/worker.go`, `internal/notify/export_test.go` | Kept the recovery seams (`recoveryPageSize`, `recoveryBound`, `orphanPage` and their setters) and took dev's `outboundClientTimeout` / `OutboundClientTimeout` name for the chunk timeout |
| Pitfall total | `dev/implementation-pitfalls.md` Appendix B | Dev's exact count line, with NOTIFY 27 and 184 IDs |
| New event seeds | `internal/api/mcp_http_test.go`, `cmd/cvert/server_test.go` | Three `RecordAlertEvent` calls that dev added pass a nil payload. These tests read the alert event feed and send no deliveries |

## Key implementation decisions

- **Renumbered, not reordered.** The applied browser-session migrations keep their numbers; only this branch's unmerged migration moved.
- **The plan's Task 1 text keeps 000071.** It records the number that was free when the plan was written; the Deviations entry and the file list name 000074. Earlier log entries keep the number they shipped under.

## Gotchas

- golang-migrate refuses two files with one version, so the merged tree fails at the first migration run until the files are renamed. `go build` and `go vet` do not show it.
- `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, a file of the test-audit session, still names 000071. That session was told and the file was left alone.

## Quality checks

- `go build ./...` and `go vet ./...` clean after the merge.
- `sqlc generate` gives no content change (`git diff --ignore-cr-at-eol --stat` empty).
- `go test ./migrations/` (whole package, including the browser-session round trip that migrates down past 000074) passed in 6.5 s. `TestMCPHTTP` (`internal/api`, 21.7 s) and `TestCommandsAgainstARealServer` (`cmd/cvert`, 7.2 s) passed.
