# At most 10 text search conditions per rule

> **Date:** 2026-12-25
> **Branch:** `claude/rule-text-cost`

## What was built

| Feature | Files | Description |
|---|---|---|
| The limit | `internal/alert/dsl/validator.go`, `field.go` | `Validate` refuses a rule or search with more than 10 conditions on `fts_query`, or with `contains`, `starts_with` or `ends_with` on `description_primary` or `affected.package`, as an error of the whole rule |
| Query editor | `web/src/lib/alertRules/check.ts`, `web/src/components/alertRules/QueryEditor.vue` | The same message before the query is sent, in the builder and in the JSON view. The number and the operators are in the generated vocabulary |
| Natural-language search | `internal/ai/schema.go`, `internal/api/ai.go` | The prompt states the limit and what to use instead. An answer above it gets 502 with a message that asks for fewer words or package names |
| Texts | `internal/mcpserver/rulelanguage.txt` (generated), `openapi.json`, `docs/agents.md`, `docs/client.md` | The limit and the conditions that count |

## Key implementation decisions

- **`Compile` does not apply the limit**, as with the value limits: a stored rule above it is evaluated, and can be renamed, enabled and dry-run. An edit of its conditions must bring them within the limit. A saved search is validated each time it runs, so one above the limit answers 422 until it is edited.
- **A `regex` does not count.** It has the limits it had: 100 conditions, a pattern of 256 bytes, a condition or watchlist that narrows the rule, and the candidate cap.
- **A condition counts by its field and operator**, whatever its value. One whose field does not take its operator has an error of its own and does not count.
- **The editor runs its own check in the builder too.** It did so only for the JSON view, because the builder cannot make the queries it refused until this limit.

## Gotchas discovered

- `refused_queries.json` is read by the DSL's, the API's and the editor's tests. Its queries for this limit are the first about the conditions as a whole that an API route locates at `conditions`, so the API test's helper has that case now.

## Quality checks

- **Go:** gofmt and golangci-lint pass; the full suites of `internal/alert/dsl`, `internal/ai` and `internal/mcpserver` pass, and in `internal/api` the tests of refused queries, AI usage, the agent guide and the spec; the whole suite runs in CI
- **Web:** the tests of the query editor and the rule and saved search pages, lint and type-check pass
