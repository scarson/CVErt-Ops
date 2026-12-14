# API handoff records the orchestrator's answers

## What was built

| Item | Description |
|---|---|
| `docs/handoffs/2026-12-14-test-audit-api-after-pr-409-handoff.md` | Records the orchestrator's answers, sent after PR #434 merged (`d5c25cf9`). |

The answers recorded:
- The 14 generic OIDC mock calls move to a shared key in the same PR as the Google fake removal. A test that needs distinct keys keeps them and is named in the plan. The saving is claimed as structural, with a timing pair reported but not relied on.
- SCIM audit Task 2.5 stays in API-U6f.
- The agent-access claims are released. `internal/ai/sanitize.go` shipped in PR #382 and `openapi_spec.go` in PR #386. `openapi.json` is unclaimed, but ask the orchestrator before a unit touches it, because any API change regenerates it.
- #419 merged as `b9583238`.
- #409 was open at `b01f2dad` with all eleven checks green at 11:35 UTC.

## Quality checks

- Docs only. It ships in PR #437 with the stable subtest name change, after `origin/dev` was merged into that branch to bring in the handoff.
