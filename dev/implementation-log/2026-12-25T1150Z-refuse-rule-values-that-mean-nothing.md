# Refuse rule values that mean nothing, and word structural faults for the author

> **Date:** 2026-12-25
> **Commits:** on `claude/rule-values`, from `0ef6dbcb`
> **Plan:** none (PLAN.md §10.2, §10.5 and §10.6 updated)

## What was built

| Feature | Files | Description |
|---|---|---|
| List values | `internal/alert/dsl/validator.go`, `sets.go`, `compiler.go` | `in`, `not_in`, `contains_any` and `contains_all` refuse an empty list, `null` for the list and a `null` item on every field. `decodeStrings` is the one reader of a list, for `Validate` and `Compile` |
| Structure errors | `internal/alert/dsl/parser.go` | `QueryMemberError` joins `UnknownKeyError` and `ConditionDecodeError`; `LocateParseError` gives each fault's place and its message for the author. `ParseRule` parses a rule whose logic and conditions come apart |
| API | `internal/api/alert_rules.go`, `saved_searches.go` | Create, PATCH, validate, the unsaved dry run and saved searches give the same faults the same places and words. The dry run of a stored rule that cannot be evaluated, and the execution of such a stored search, answer 422 with the errors |
| Web editor | `web/src/lib/alertRules/check.ts`, `web/src/components/alertRules/QueryEditor.vue` | The JSON view refuses these queries before it sends them, with the server's words |
| Shared cases | `internal/alert/dsl/testdata/refused_queries.json` | 88 refused queries with their errors, read by the tests of the language, the API routes and the web editor |
| Texts | `internal/ai/schema.go`, `internal/alert/dsl/cmd/rulecatalog/`, `docs/client.md`, `docs/agents.md`, the OpenAPI document | What a list must hold, and the 422 for stored queries |

## Key implementation decisions

- **No reading of an empty list is kept.** On the seeded corpus `in []` and `contains_any []` matched no CVE, and `not_in []` and `contains_all []` matched all 62. The second kind filters nothing under `and` and makes an `or` rule match everything.
- **Stored rules fail closed through `Compile`,** so the evaluator needed no change: it sets a rule that does not compile to `status=error` and logs the error, which names the field, the operator and the item.
- **The dry run of a stored rule validates it only after a failure.** A rule that can be compiled keeps the answer of its own failure.
- **The change of the model's prompt changes its version,** so cached answers of the natural-language search are asked for again.

## Gotchas discovered

- **`json.Unmarshal` into `[]string` reads a `null` item as `""`,** and into `[]Condition` reads a `null` element as an empty condition. Pointer elements tell them apart.
- **`pq.Array` of a nil slice binds SQL NULL,** which is why `contains_all null` matched nothing while `contains_all []` matched everything.

## Quality checks

- **Deliberate breaks:** 18 (list reader, parser, API locations, stored rule and search, editor), each caught by a test.
- **golangci-lint, go vet, go build, web lint and type-check:** clean.
- **Tests:** `internal/alert/dsl`, `internal/ai`, `internal/mcpserver`, `internal/apiclient`, `internal/jsontype` and all web unit tests in full; the named tests of `internal/api` and `internal/alert`. The full suites run in CI on the pull request.
