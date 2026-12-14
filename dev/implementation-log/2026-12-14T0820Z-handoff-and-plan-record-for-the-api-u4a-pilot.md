# Handoff and plan record for the API-U4a pilot

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u4a-plan.md` | Phases 2 and 3 marked committed (`a80f195a`, `7690b4d6`), Phase 4 in progress; the paired-timing results, break-test lines, case-set results, deviations (string IDs in the caller, mechanical conversion, two setup statements left unstrengthened, extra 4-slot runs) and discoveries (host load, `t.Fatalf` from goroutines in `auth_test.go`) |
| `docs/handoffs/2026-12-14-test-audit-api-u4a-pilot-handoff.md` | Handoff for the `internal/api` area: state, in-flight steps of the pilot, queued units, deferred items, guardrails, continuation prompt |

## Key implementation decisions

- **The pilot's result is recorded as within noise at 24 slots and inconclusive overall.** The serial email test carries the shared container start, so package elapsed cannot show the saving, and the commit-2 runs overlapped other sessions' DB runs.

## Quality checks

- Documentation only. The pilot's code commits were checked by targeted runs (case sets SAME) and four break tests.
