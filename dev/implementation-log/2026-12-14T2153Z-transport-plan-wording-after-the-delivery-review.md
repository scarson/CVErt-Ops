# Transport plan wording after the delivery review

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-default-transport-plan.md` | Astra's review of the delivery addition (turn 34, "ready to merge once CI passes; no code changes required"). |

The plan changes:
- the goal and architecture now include the delivery worker test;
- the MCP site is stated as released, not deferred;
- the discoveries' introduction says the delivery site was added to Phase 1;
- the nil-transport description is in the past tense.

## Key decisions

- **Correction to `2026-12-14T2149Z-delivery-worker-test-client-off-the-shared-default-transport.md`,** which is left as committed. "The test body itself cannot be driven in a loop" should read: the probe exercises the production send with the worker's client, avoiding repeated database setup, rotation and replay. The `t.Cleanup` closes the clone's idle connections.

## Quality checks

- Docs only.
