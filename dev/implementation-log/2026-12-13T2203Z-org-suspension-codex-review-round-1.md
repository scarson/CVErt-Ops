# Org suspension: codex review round 1

Codex (`gpt-6.3-astra`, high) reviewed PR #305 at 0d1af3fb against
`dev/plans/2026-12-13-org-suspension-design.md`. Nine findings; eight fixed, one declined.

## What was built

| Finding | Fix |
|---|---|
| Retention deleted held deliveries after 90 days | `CleanupNotificationDeliveries` deletes only finished deliveries; `pending` and `processing` are kept |
| Orphan recovery re-fanned a suspended org's events into its held open batch every pass | `OrphanedAlertEvents` leaves out suspended orgs |
| Invitation page showed "different email" for a suspended org | It checks for `org_suspended` first (`PROBLEM_ORG_SUSPENDED` in `web/src/lib/api/problems.ts`) |
| Switcher and banner stayed stale after a suspend | A 403 `org_suspended` reloads `/auth/me` (`orgSuspendedMiddleware`); the admin toggle calls `auth.setOrgSuspended` |
| Evaluator tests did not follow one rule through suspension and back | Rewritten on the merge-pipeline fixture, asserting on queued delivery rows |
| Digest test did not show the restored digest's contents | Seeds CVEs before and after the skipped run, checks the sent list is emptied and the payload |
| Evaluator tests seeded CVEs with raw SQL | Seeded with `merge.Ingest`; EPSS with the adapter's `UpdateCVEEPSS` statement |
| `ListUserOrgs` and `callerOrg` comments said the caller can act in every listed org | Reworded |

## Key implementation decisions

- **Declined: a held digest is dated when it is sent.** Every delayed delivery, retries included, renders with
  the sending date; changing that is outside this change.
- **Retention keeps unsent deliveries for every org**, not only suspended ones: a `pending` or `processing` row
  is never finished work.

## Quality checks

- **Tests:** targeted suites in `internal/alert`, `internal/notify`, `internal/store`, `internal/retention` pass; a
  mutation that removes the realtime suppression fails `TestSuspendedOrg_RealtimeRecordsWithoutDelivery`. SPA
  type-check, lint and the affected unit tests pass.
