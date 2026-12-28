# Targeted advisory answer: target_id on POST /check, server and client wrapper

## What was built

| Feature | Where |
|---|---|
| `check.EvaluateWithTarget`: every result carries `Target {id, evaluated, records}` when a target is requested; each matching grouped record keeps the outcome the evaluator already computed (`affected`, `not_affected`, `cannot_evaluate`, `retracted`) and its listed form's reason, fix and priority | `internal/check/evaluate.go`, `results.go` |
| `check.MatchesTarget` (record ID is the target, or the CVE the ID names) and `check.MaxTargetRecords()` (tracker prefix count plus one) | `internal/check/advisory.go` |
| `target_id` on the check request: 1 to 256 characters, no whitespace, control character or `/`, refused with 422 at `body.target_id` before any candidate is read; wrong JSON type is 400 | `internal/api/check.go` |
| Spec types `CheckTarget` (records `maxItems` from `check.MaxTargetRecords()` in `TransformSchema`) and `CheckTargetRecord` (nullable enums list null) | `internal/api/check.go`, `openapi.json`, `schema.d.ts`, `client.gen.go` |
| Client: the batch encoder writes `items` first and the request-level members after it, so `target_id` (which the generated struct places after `Items`) no longer breaks every batch; shape rules and a records bound for the block; a presence check refusing `target` in a run that asked for none; per-result acceptance rules against the evaluator | `internal/apiclient/check.go`, `shape.go` |
| Guide section "Asking about one advisory" and two rows in the limits table | `docs/agents.md` |

## Key implementation decisions

- **No second pass or query** — dispositions are captured where the loop already has them: before the retracted skip, before the not-affected skip, and from the listed advisory for the others. The block is allocated before the early returns, so invalid and over-limit items get `evaluated: false` with no extra rows grouped.
- **`EvaluateWithLimits` kept; `EvaluateWithTarget` added** — avoids touching store tests outside the slice. An empty target means none (the handler never passes an empty one).
- **Client CVE association checked only for IDs of a known form** (`CVE-` or a tracker prefix followed by `CVE-`), as the brief states; a record of another form whose `cve_ids` name the target is accepted.
- **Verdict against disposition compared only when the client knows both values**; an unknown disposition is kept, reported in `Unsupported`, and skipped by the rules that read its meaning.

## Gotchas discovered

- **The batch encoder assumed `items` was the envelope's last member** — regenerating put `TargetId` after `Items`, and every targeted batch was malformed JSON (seen in the red run: `invalid character 'i' after object key:value pair`).
- **The Write tool decoded ` `, ` ` and `​` in Go test source into raw characters** (staticcheck ST1018 on the zero-width space); restored with sed.

## Quality checks

- **go build ./...:** pass, after merging `origin/dev` (which had added DBSC spec changes; the regenerated artifacts were unchanged by the merge).
- **golangci-lint (`internal/check`, `internal/api`, `internal/apiclient`):** 0 issues.
- **Tests:** named `internal/check` tests (new `TestEvaluateTarget`, `TestMatchesTarget`, and the extended or call-site-changed evaluate tests); named DB-free `internal/api` tests and the five spec guards; one database test `TestCheckIntegration_Target` (one red, one green); whole `internal/apiclient`, `internal/apiclient/gen` and `internal/mcpserver`. All pass.
