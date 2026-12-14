# MCP check_components: target_id and whole target blocks

> **Date:** 2026-12-14
> **Commits:** `f9685548`..`4401f341` on `feat/mcp-check-target`
> **Brief:** `docs/handoffs/2026-12-14-agent-access/mcp-check-target-brief.md` (the tool's `target_id` input and how it presents each answer's `target` block)

## What was built

| Feature | Files | Description |
|---|---|---|
| `target_id` input | `internal/mcpserver/check.go` | Optional root string, 1 to 256 characters as `CheckRequest.target_id` declares, sent unchanged as `TargetId`; absent sends no member |
| Whole target blocks | `internal/mcpserver/check.go` | Each answer carries the block the client accepted; answers whose blocks do not fit together are withheld whole, largest block first, ties by highest index |
| Two size causes | `internal/mcpserver/check.go`, `results.go` | `errorBody.code`: `compact_answer_too_large` and `target_budget_exceeded`, kept apart in the cause key |
| Description | `internal/mcpserver/check.go`, `events.go` | `target_id`, the block's readings, both codes with recoveries, the retracted-record correction; the alert feed's `body_too_large` wording |
| Tests | `internal/mcpserver/check_test.go`, `check_helpers_test.go`, `catalog_data_test.go`, `internal/api/mcp_http_test.go` | Database-free renderer tests for every selection case and the exact 48,000-unit boundary; a targeted check over the seeded corpus |

## Key implementation decisions

- **One struct per answer through selection** (`checkParts`): answer, component, evidence and target stay together, so withholding an answer cannot attach another item's component or advisories to a survivor. `fillCheck` receives slices built from the survivors.
- **Measure, then confirm once**: each step encodes the result without blocks (bounded by the reservations) and adds each block's cached length plus `"target":,`. Only a result the measure puts inside the budget is encoded whole, once; if that encoding disagreed, the blocks are taken off and withholding continues, so a measure error could never show an over-budget or cut result.
- **The loop ends on fit or no block left**, never on "no room saved": the first withholding adds the partial message, a cause and an unanswered entry.

## Quality checks

- **golangci-lint** (`./internal/mcpserver/... ./internal/api/...`): 0 issues.
- **Tests:** `internal/mcpserver` whole once (one failure, a lost space in the alert feed description, fixed and that one test rerun: pass); `TestMCPHTTP` red then green; the five spec and inventory guards pass. `openapi.json` and `go.mod` unchanged.
- **Worst case with targets:** 47,989 characters (16 worst compact answers with record-free blocks of a 256-character escaped `target_id`; 9 answered, 7 withheld). Five-record blocks, each larger than the room the compact answers leave, withhold every answer: 13,594 characters.
- **Seeded corpus** (`CVE-2026-109618`): all three blocks fit; php's block 271 characters, Node's 54, the invalid item's 55.
