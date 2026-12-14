# Plan for the groups helper adoption and two merge records

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-groups-helper-adoption-plan.md` | The ten request helpers of `groups_test.go` become one `doAuthed` call each, with signatures unchanged. Its 23 `newRegisterServer(t, db, "open")` calls become `newTestServer(t, db).ts`, whose default config is the same. A separate commit makes `TestDBLockout_FailOpenOnDBError` capture and assert its expected `ERROR` record. Phase 1 is claimed. Assigned by the orchestrator: decision D10 item 3, and the fail-open log as its own commit. |
| `dev/plans/2026-12-14-test-audit-api-u3-shared-smtp-plan.md` | Marked shipped: PR #411 merged at `0a389205` after CI passed every job on head `d82a9b6e`. |
| `dev/plans/2026-12-14-test-audit-api-u11-lockout-real-store-plan.md` | Marked shipped: PR #416 merged at `def343d5` after CI passed every job on head `a785dd5c`. |

## Key decisions

- **Plan review:** one Astra round (turn 21). It corrected the builder count (23, not 10) and named a witness test for each break. A CSRF-less POST must fail in `TestCreateGroup_Success`; invite-only mode must fail Bob's second registration in `TestCreateGroup_AsViewer`, because invite-only still lets the first user register.
- **Breaks in a held file:** the two breaks edit `testserver_test.go`, which PR #409 holds, only temporarily. Those edits are never committed.

## Quality checks

- Docs only.
