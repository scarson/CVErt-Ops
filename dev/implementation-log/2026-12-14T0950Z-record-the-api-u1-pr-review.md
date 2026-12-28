# Record the API-U1 PR review

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u1-corpus-template-plan.md` | Records PR #397 and its link, and the Astra PR review (turn 14). The empty-database expectation is now stated as the behaviour before Phase 3. The prohibition on changing assertions now excepts the authorized Phase 3 addition. |
| `2026-12-14T0944Z-check-integration-golden-tests-on-the-corpus-template.md` | Corrected: the control `TestRoleRecompute_SingleGroup` was parallel at the base too. Its 0.14 s → 5.54 s comes from the shared PostgreSQL start moving into the parallel phase (at the base, the serial NVD test started the cluster), not from leaving the serial phase. |

## Quality checks

- Docs only. The review confirmed the test code, the selection and every logged figure.
