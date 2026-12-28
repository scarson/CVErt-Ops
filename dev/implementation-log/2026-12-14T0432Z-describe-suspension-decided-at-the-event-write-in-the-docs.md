# Describe suspension decided at the event write in the docs

> **Date:** 2026-12-14
> **Commits:** `0a08c7a8` on `claude/suspension-at-event-write`
> **Plan:** `dev/plans/2026-12-14-suspension-decided-at-event-write.md` (Task 2: docs)

## What was built

| Feature | Files | Description |
|---|---|---|
| PRD | `PLAN.md` §17 site admin API, orgs bullet | A suspended org's fires are recorded suppressed and its resolutions are not sent; the suspension that decides each is read when the event is written, under a share lock on the org row that a suspend or unsuspend waits for. Points to this branch's plan next to the org suspension design |
| PRD | `PLAN.md` §10.3, resolution alerts | A resolution is sent only if the org is not suspended when the event is resolved; the resolving transaction reads the suspension after the alert event feed lock |
| PRD | `PLAN.md` §10.4 | A reopen written while the org is suspended is recorded with delivery suppressed; a new bullet says fire times are the recording statement's start (`statement_timestamp()`), so lock waits cannot make a later fire earlier; the page-upsert paragraph says a suspended org's page is written only while the org is still suspended, otherwise its matches are recorded one by one |
| Agent guidance | `CLAUDE.md`, `AGENTS.md` | The "Alert evaluation" `alert_events` bullet, identical in both files, names `RecordActivationAlertEvents` (activation pages), `RecordSuspendedOrgAlertEvents` (a suspended org's page, same SQL, only while still suspended) and the suspension read in `RecordAlertEvent` and `ResolveAlertEvent` after the feed lock (`GetOrgSuspendedForShare`) |
| Pitfalls | `dev/implementation-pitfalls.md` | New NOTIFY-26 (per-event state decided from a value read at batch start), including the `now()` versus `statement_timestamp()` fire-time point; a §5 checklist line, a §2 See Also line, TOC and Appendix B counts, and an Appendix A changelog row |

## Key implementation decisions

- **NOTIFY-26 goes in §5 (Notification & Alert)** — the stale value and its consequences are in the evaluator; the locking and timestamp rules also apply to SQL in general, so §2's See Also points to it.
- **The `ListActiveRulesForEvaluation`/`ListActiveRulesForEPSS` and upsert comments in `internal/store/queries/alert_rules.sql`** were updated in Task 1 (`7e14e9fa`) and already match; not changed here.

## Quality checks

- Docs only; no tests run. Full suite not run.
