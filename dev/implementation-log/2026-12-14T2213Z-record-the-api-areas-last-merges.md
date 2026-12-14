# Record the api area's last merges

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md` | Phase 3 (API-U6b) shipped: PR #478 merged at `59b2e36f`. All phases shipped. |
| `dev/plans/2026-12-14-test-audit-api-identity-mocks-shared-key-plan.md` | Phases 1-2 shipped: PR #484 merged at `5fed0ddb`. |
| `dev/plans/2026-12-14-test-audit-api-default-transport-plan.md` | Phase 2 shipped: PR #495 merged at `19522fbe`, at `1e93403a` and `436d0431`. Both phases shipped. |
| `docs/handoffs/2026-12-14-test-audit-api-after-pr-409-handoff.md` | A status block at the top: every unit the handoff lists as waiting has shipped, with each PR and merge commit. No `api` unit was assigned when this was written. |

## Key decisions

- **Correction to `2026-12-14T2203Z-mcp-http-tests-off-the-shared-default-transport.md`,** which is left as committed. Its "the hook runs 600 times, two pooled connections per handshake" should read: each probe run recorded 600 successful returns to the idle pool across 300 handshakes. One connection can be returned more than once (Astra turn 35). PR #495's body carries the same correction.

## Quality checks

- Docs only.
