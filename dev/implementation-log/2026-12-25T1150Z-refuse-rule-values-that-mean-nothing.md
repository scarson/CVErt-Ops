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
| Activation | `internal/api/alert_rules.go` | `PATCH` with `enabled: true` on a rule that cannot be evaluated as stored answers 422 with the errors of its dry run and changes nothing |
| Stored faults in the web app | `web/src/lib/alertRules/messages.ts`, the rule's detail page, `SavedSearchResults.vue` | The pages say which condition is at fault and why |
| NUL character | `internal/alert/dsl/validator.go` | Refused in every text value: Postgres takes it in neither `text` nor `jsonb`, so a rule that held one was valid and then failed with a 500 |
| Upgrade guide | `docs/deployment/upgrading.md` | What happens to stored rules and searches without a value, a query that finds them, and how to correct them |
| Web editor | `web/src/lib/alertRules/check.ts`, `web/src/components/alertRules/QueryEditor.vue` | The JSON view refuses these queries before it sends them, with the server's words |
| Shared cases | `internal/alert/dsl/testdata/refused_queries.json` | 98 refused queries with their errors, read by the tests of the language, the API routes and the web editor |
| Texts | `internal/ai/schema.go`, `internal/alert/dsl/cmd/rulecatalog/`, `docs/client.md`, `docs/agents.md`, the OpenAPI document | What a list must hold, and the 422 for stored queries |

## Key implementation decisions

- **No reading of an empty list is kept.** On the seeded corpus `in []` and `contains_any []` matched no CVE, and `not_in []` and `contains_all []` matched all 62. The second kind filters nothing under `and` and makes an `or` rule match everything.
- **Stored rules fail closed through `Compile`,** so the evaluator needed no change: it sets a rule that does not compile to `status=error` and logs the error, which names the field, the operator and the item.
- **The dry run of a stored rule validates it only after a failure.** A rule that can be compiled keeps the answer of its own failure.
- **The change of the model's prompt changes its version,** so cached answers of the natural-language search are asked for again.

- **Activation asks `Compile`, not `Validate`.** `Compile` also takes values that `Validate` refuses for new rules, such as a package name with a space at its end. A stored rule with one is evaluated, so it can be activated.

## Gotchas discovered

- **`json.Unmarshal` into `[]string` reads a `null` item as `""`,** and into `[]Condition` reads a `null` element as an empty condition. Pointer elements tell them apart.
- **`pq.Array` of a nil slice binds SQL NULL,** which is why `contains_all null` matched nothing while `contains_all []` matched everything.
- **`JSON.parse` reads `1e400` as `Infinity`,** which is a number, while the server refuses it. The web check tests for it.
- **`strconv.Quote` escapes what does not show, `JSON.stringify` does not.** The web check quotes names as the server does, so a no-break space in a field name is seen.

## Quality checks

- **Agreement of `Validate` and `Compile`:** `TestValidateAndCompileAgree` runs every field and operator with a fixed list of sound and unsound values, and 20,000 generated rules; `FuzzParseValidateCompile` ran 1.9 million inputs without a panic or a difference. `Compile` takes what `Validate` refuses only for the seven kinds of message that the test lists.
- **Deliberate breaks:** 35 (list reader, parser, API locations, activation, stored rule and search, evaluator, editor), each caught by a test.
- **Chromium against a real server:** all 98 refused queries in the JSON view gave the server's words, blocked saving and kept the focus in the editor; screenshots of 15 at 375 and 1280 px. The correction of a stored rule and a stored search was driven through the pages.
- **golangci-lint, go vet, go build, web lint and type-check:** clean.
- **Tests:** `internal/alert/dsl`, `internal/ai`, `internal/mcpserver`, `internal/apiclient`, `internal/jsontype` and all web unit tests in full; the named tests of `internal/api`, `internal/alert` and `internal/store`. The full suites run in CI on the pull request.
