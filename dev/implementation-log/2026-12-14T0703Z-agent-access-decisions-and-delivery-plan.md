# Agent access decisions and delivery plan

## What was built

| Feature | Files | Description |
|---|---|---|
| Decisions and delivery plan | `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` | Settles the open decisions of the API client CLI and MCP server design, records the assessment of the API as an agent would use it, and replaces the design's three pull requests with smaller slices. |
| Design marked superseded in part | `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` | A note under the title points to the decisions and to the list of statements that landed work has overtaken. The design's text is otherwise unchanged; a later slice folds the corrections in. |
| Review ledger closed | `dev/plans/reviews/2026-11-13-api-client-cli-and-mcp-server-design.ledger.md` | Records that Sam delegated the decisions on 2026-12-14, which items differ from the design's recommendation, and why the run closes without the closure reads. |
| Status lines | `PLAN.md`, `README.md` | The CLI and MCP work moves from "waiting for a decision" to "in progress". |

## Key decisions

- **MCP over HTTP is built before the CLI.** An agent needs no CLI to use the HTTP endpoint, and the design had put the whole CLI ahead of the first MCP tool.
- **REST contract fixes come first**, because the generated client is built from the spec and several filters silently meant something other than what they said.
- **A CVE-only watchlist replace is its own route**, not a query parameter on the whole-list replace, which ignores unknown query parameters and would delete every package and CPE item.
- **The MCP endpoint ships disabled** and is switched on by default in the pull request that passes the checks with Claude Code and Codex against a running server.
- **The acceptance question is narrowed**, and a `target_id` on the version check is planned to restore "is X at V affected by CVE Y" using the existing evaluator.

## Gotchas

- Pull requests into `dev` run no CI; the workflow triggers on `main` only. The plan names the five database-free guard tests each spec-changing slice runs.
- Feed positions of events that existed before the feed are negative, so a cursor for position zero is not a start-of-feed cursor.
- `segmentio/asm`, linked through the MCP SDK's JSON decoder, has had no commit since 2023-11; the design called it active.

## Quality checks

- Docs-only change; no tests run.
- Full suite: not run since `36c52358`.
