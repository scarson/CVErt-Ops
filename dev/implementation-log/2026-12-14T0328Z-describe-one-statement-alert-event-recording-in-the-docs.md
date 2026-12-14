# Describe one-statement alert event recording in the docs

> **Date:** 2026-12-14
> **Commits:** `1f395be4` on `claude/atomic-match-recording`
> **Plan:** `dev/plans/2026-12-14-atomic-alert-event-recording.md` (Task 4: docs)

## What was built

| Feature | Files | Description |
|---|---|---|
| Agent guidance | `CLAUDE.md`, `AGENTS.md` | The "Alert evaluation" `alert_events` bullet, identical in both files, names `RecordAlertEvent` (`ON CONFLICT ... DO UPDATE ... WHERE alert_events.last_match_state = false RETURNING id`, an ID only for an insert or a reopen, fan-out only for those) and `RecordActivationAlertEvents` (the same upsert over a page, returning the count of events inserted or reopened) |
| PRD | `PLAN.md` §10.4 | The exactly-once paragraph requires the one-statement upsert and says why an insert and a separate reopen must not be split |
| Pitfalls | `dev/implementation-pitfalls.md` | NOTIFY-14 (alert_events dedup) and NOTIFY-20 (evaluator cursor re-scan window) fix texts and the §5 dedup checklist line name the upsert. New DB-28 (cleanup deletes and split upserts lose a row a concurrent writer changed), two §2 checklist lines, a §5 See Also line, TOC and Appendix B counts, and an Appendix A changelog row |
| Skills | `.claude/skills/pitfall-check/SKILL.md`, `.claude/skills/schema-review/SKILL.md` | The `alert_events` dedup checks named `ON CONFLICT DO NOTHING RETURNING id` and would have flagged the current code; they name the upsert |
| Log correction | `dev/implementation-log/2026-12-14T0319Z-record-an-activation-page-in-one-statement.md` | The decision bullet describes the `startHeldCall` helper the test uses, and the commits line adds `6384b8ef` |

## Key implementation decisions

- **DB-28 goes in §2 (Database)** — both shapes are SQL patterns that apply to any table; NOTIFY-14 and the §5 See Also point to it.
- **DB-28's lesson names when the CTE-only cleanup shape is safe** — when no statement can move a qualifying row back out of eligibility. The other `retention.sql` cleanups (`cve_raw_payloads.ingested_at`, `feed_fetch_log.started_at`, `job_queue` in `succeeded` or `dead`, `refresh_tokens.expires_at`) have no update that does, so they were left as they are.

## Quality checks

- Docs only; no tests run. Full suite not run.
