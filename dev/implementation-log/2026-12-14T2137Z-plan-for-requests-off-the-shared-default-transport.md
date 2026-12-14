# Plan for requests off the shared default transport

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-default-transport-plan.md` | The plan, reviewed by Astra in one round (turn 32, all applied). Phase 1, the SCIM group tests, is recorded as committed at `b63bd75c`. Phase 2, the MCP HTTP helpers, is ⏸ deferred until the orchestrator releases `mcp_http_test.go`, which PR #485 holds. The Discoveries list the exposed `TestRotateAndReplay_RecoversChannel` (`deliveries_test.go`) and the unexposed EPSS site. |

## Quality checks

- Docs only. The runs are recorded in `2026-12-14T2135Z-scim-group-tests-off-the-shared-default-transport.md`.
