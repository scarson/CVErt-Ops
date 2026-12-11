# Dry-run look-back: PLAN.md and deferred-features docs

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 6: document both dry-run endpoints, the look-back, the read-only transaction and the limits)

## What was built

| Change | Where |
|---|---|
| §10.6 Rule Validation & Dry-Run Endpoints: the saved-rule dry-run's response fields and optional `{ "lookback_days": n }` body; the unsaved-rule endpoint `POST .../alert-rules/dry-run` (viewer+, body, 422 locations, watch-scoped keys denied); a look-back subsection (window, NULL and future `date_published` excluded, JSON block, ISO weeks, severity buckets, samples, `partial` with counts omitted, `basis` as an estimate from current data, matches not notifications); a "Dry-run transaction and limits" paragraph (read-only org-scoped transaction, no RLS bypass, 10 s statement timeout answering 503 `urn:cvert:error:dry_run_time_limit`, at most 2 concurrent dry-runs per process answering 503 with `Retry-After: 1`). | `PLAN.md` |
| Appendix B, alert rules: the unsaved dry-run route added after `validate`; both dry-run entries name the optional `lookback_days` estimate and point at §10.6. | `PLAN.md` |
| §1.4 Alert Rule Dry-Run Sidebar: the API is built and names both endpoints; the sidebar UI remains deferred; constraints for the sidebar (counts are matches on current data, `partial`, the two 503 answers). | `dev/deferred-features.md` |

## Corrections to existing text

- §10.6 required that dry-run run in a transaction that always rolls back and never commits, or alternatively in a read-only code path. The dry-run transaction is read-only and commits; the paragraph now states that Postgres refuses any write in it and that the code path executes no insert. The rationale (a committed `alert_events` row poisons the dedup baseline) is kept.
- §10.6 listed "time elapsed" in the dry-run's execution metadata. The response has no such field (`match_count`, `candidates_evaluated`, `partial`, `sample_cves`); the text names the real fields.
- `dev/deferred-features.md` §1.4 described the sidebar text as "would have triggered N alerts in the last 48 hours" and the pitfall as a rolled-back transaction. The look-back counts matches by publication date, not alerts, and the transaction is read-only; both are corrected.

## Decisions

- PLAN.md §7.1 "Route scope" lists the routes a `watch` key may call, and denies every other route by default; it lists no denied routes. It needs no edit for the unsaved dry-run. §10.6 states that a watch key is denied both dry-run routes, because the saved-rule dry-run is also off the allow-list (`key_scope_inventory_test.go` marks it `scopeDeny`) and naming only the unsaved one would suggest the saved one is allowed.
- The concurrency limit is described as "per server process", matching how §16 describes the version check's limit, because the semaphore is in-process.

## Quality checks

- Docs only: no code changed, no tests run.
