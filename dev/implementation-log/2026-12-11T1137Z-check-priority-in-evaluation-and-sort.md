# Version check sets priority tiers during evaluation and lists advisories by tier

> **Date:** 2026-12-11
> **Branch:** `feat/version-check-exploitation-tiers`
> **Plan:** `dev/plans/2026-12-10-version-check-exploitation-tiers-plan.md` (task 3: set advisory and item priority in evaluation, sort advisories by tier first)

## What was built

| Change | Where |
|---|---|
| `Advisory.Priority`, `ItemResult.Priority` (`*string`, JSON `null` when absent) and `Results.PriorityEPSSThreshold`. | `internal/check/results.go` |
| `EvaluateWithLimits` and `evaluateItems` take a trailing `epssThreshold`; `Evaluate` passes `DefaultEPSSThreshold`. `evaluateItems` echoes it in `PriorityEPSSThreshold`. `evaluateAdvisory` sets `adv.Priority` with `advisoryPriority`. `evaluateItem` sets the item's priority from every listed advisory before the listing is cut to 100. | `internal/check/evaluate.go` |
| `sortAdvisories` compares `priorityRank` first, then its existing keys. | `internal/check/advisory.go` |
| API mirror fields with enums and docs: `CheckAdvisory.Priority`, `CheckItemResult.Priority`, `CheckResults.PriorityEPSSThreshold`; the `advisories` doc states the tier-first order. `runCheck` passes `check.DefaultEPSSThreshold` until the request carries a threshold. | `internal/api/check.go` |
| Regenerated `openapi.json` (`GENERATE_OPENAPI=1 go test -run '^TestOpenAPISpec$' ./internal/api/`) and `web/src/lib/api/schema.d.ts` (`openapi-typescript`). | `openapi.json`, `web/src/lib/api/schema.d.ts` |

## Decisions

- The item's tier reads `res.Advisories` before truncation. Not-affected advisories are not in that list and cannot-evaluate ones have no tier, so the list holds exactly the tiers that count.
- JSON position: `priority` follows `in_cisa_kev` on an advisory and `reason` on an item; `priority_epss_threshold` follows `feeds`. `TestCheckResponseTypesMatchResults` compares bytes, so both struct pairs keep the same field order.
- Existing expectations changed only for the added fields: `TestEvaluateJSON` (the `priority` and `priority_epss_threshold` keys) and `TestEvaluateAdvisoryFields` (`kev` and `other` tiers). No existing order expectation changed: in `TestEvaluateListing` the KEV advisory is the only `kev` tier and the rest are `other`, so the old and new orders agree.
- Tier rank 4 (no tier) covers cannot-evaluate advisories, so the existing "Affected first" key never decides between advisories of different tiers. It is kept as the plan says.

## Gotchas

- The worktree has no `web/node_modules`; the main checkout's `openapi-typescript` 7.13.0 (the version `package.json` pins) generated the client types. The diff holds only the three check fields and the changed `advisories` doc.

## Quality checks

- Before the sort change, `TestEvaluatePriorityBeforeTruncation` failed (first listed `CVE-2026-1000`, the `kev_ransomware` advisory cut) and `TestSortAdvisoriesByPriority` failed.
- `go test ./internal/check/ -count=1`: 115 top-level tests, 801 including subtests, pass.
- `go test ./internal/api/ -count=1 -run 'Check|OpenAPI|Openapi|Spec'`: 38 pass, including the Docker-backed check integration tests, after regenerating the spec.
- `go test ./internal/store/ -count=1 -run 'TestReadCheckCandidates|Below'`: 24 pass.
- `golangci-lint run --allow-parallel-runners ./internal/check/... ./internal/api/... ./internal/store/...`: 0 issues.
