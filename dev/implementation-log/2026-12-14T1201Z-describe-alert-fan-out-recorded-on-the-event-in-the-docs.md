# Describe alert fan-out recorded on the event in the docs

> **Date:** 2026-12-14
> **Commits:** `c20fb0e4` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 10 Task 10 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Guarantee", "Schema" and "Docs")

## What was built

| Feature | Files | Description |
|---|---|---|
| PRD | `PLAN.md` §10.4 | Two bullets: a fire with delivery enabled stores its payload in `fanout_payload` for fan-out, and a fire at the CVE's current hash retires superseded payloads. The atomic-insert paragraph says fan-out claims the stored payload and a lost one stays for recovery, and that the page upsert's internal `RETURNING` feeds supersession while its result stays the count of rows inserted or reopened |
| PRD | `PLAN.md` §11.2 | New paragraphs: the fan-out claim in one transaction over the rule's channels in channel-ID order, the guarantee, orphan recovery from the stored payload with its cursor traversal, and the upgrade requirement for migration 000071. The fan-out isolation and `errgroup` paragraphs say the per-channel independence applies to delivery attempts |
| PRD | `PLAN.md` §21.2 | The `alert_events` row says an open event whose fan-out is owed is kept, and a resolved event is deleted by age whatever its payload |
| Agent guidance | `CLAUDE.md`, `AGENTS.md` | The "Notification delivery" fan-out bullet distinguishes the one-transaction enqueue from independent per-channel delivery attempts. The `alert_events` bullet adds the stored payload and supersession. Both sections are identical in the two files |
| Pitfalls | `dev/testing-pitfalls.md` §14 | "Fan-out error independence" covers both sides: one channel's failed attempt does not stop the others, and one channel's failed upsert leaves no channel with a delivery and keeps the payload |
| Pitfalls | `dev/implementation-pitfalls.md` | NOTIFY-26's fire-time paragraph no longer says recovery compares `last_fired_at`. New NOTIFY-27 (fan-out inferred from delivery timestamps). The fan-out checklist line is qualified and a NOTIFY-27 line added; a §2 See Also line, the TOC and Appendix B counts, and an Appendix A changelog row |
| Records | `dev/plans/2026-12-13-org-suspension-design.md`, the fan-out design, `docs/handoffs/2026-12-14-alert-fanout-implementation-handoff.md` | The suspension design's orphan-recovery follow-up is marked done; the fan-out design's status says implemented, and its prerequisite list names PR 2 by number only; the handoff gains a final-state section with the two out-of-scope follow-ups |

## Key implementation decisions

- **NOTIFY-27 is the next free number.** The branch merged `origin/dev` at `f9cee73d`, and `dev` (fetched before the edit) has no NOTIFY entry after NOTIFY-26.
- **AGENTS.md gains the cursor re-scan window bullet** (implementation-pitfalls NOTIFY-20, evaluator cursor skips rows stamped before it) that CLAUDE.md already had. It was the only difference between the two files' "Alert evaluation" and "Notification delivery" sections.
- **PLAN.md §21.2 was not in the plan's list.** Its retention note was incomplete once retention keeps owed events, so one sentence was added.

## Left unchanged

- `dev/plans/2026-12-13-org-suspension-design.md`, the delivery-worker row of "Background work", still says recovery builds its payload from the CVE's current row and skips an event fired past at a newer hash. It records the suspension design as approved; only its "Out of scope" entry was to change.
- `dev/implementation-pitfalls-original.md` (item 6.4, `sync.WaitGroup` fan-out) is the original pitfalls list, kept as a record.
- NOTIFY-12 and NOTIFY-13 describe the delivery loop and its goroutines, which still match `internal/notify/worker.go`.
- `migrations/000058_resolution_delivery_kind.up.sql` describes the earlier recovery condition; applied migrations are not edited (plan, Discoveries).

## Quality checks

- Docs only; no tests run.
- `git diff --stat` and `git diff --ignore-cr-at-eol --stat` agreed, and every changed file keeps CRLF on every line.
- `diff` of the "Alert evaluation" to "API correctness" span of `CLAUDE.md` and `AGENTS.md`: identical.
