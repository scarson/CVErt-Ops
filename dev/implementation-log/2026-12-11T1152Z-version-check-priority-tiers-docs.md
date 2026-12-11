# Version check priority tiers: PLAN.md, CLI design and doc wording

## What was built

- PLAN.md §16 gains "Version check priority tiers": the four tiers and their order, null priority for advisories that cannot be evaluated, the item priority over all affected advisories, the tier-first sort, `epss_threshold` (0 < x <= 1, default 0.1, echoed as `priority_epss_threshold`), and `exploit_data` with its 3-day `stale` rule. §9.2 points to it, and the Appendix B line for `POST /check` mentions tiers and freshness.
- The API client CLI design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` §5.4) gains a proposal paragraph: print `priority`, pass `--epss-threshold`, offer `--fail-on kev_ransomware|kev|epss_high`, and merge `priority_epss_threshold` and `exploit_data` across batches.
- Doc wording from the task reviews: the threshold is the score at or above which an affected advisory *not in CISA KEV* is `epss_high` (a KEV advisory is `kev` or `kev_ransomware` whatever its score); the `DefaultEPSSThreshold` comment points to PLAN.md instead of restating the measurement; the truncation test's comment says what it checks. `openapi.json` and `web/src/lib/api/schema.d.ts` regenerated for the doc change.

## Decisions

- The default threshold rests on a measurement of the public EPSS file the feed reads (`epss_scores-current.csv.gz`, which redirected to the 2026-12-10 file, model v2026.06.15): 424,895 scored CVEs, 17,886 (4.21%) at or above 0.1, 4,494 (1.06%) at or above 0.5. The kept full-ingest database was not used.
- The CLI `--fail-on` flag does not contradict §5.4's decision against failing on statuses: a tier exists only on an `affected` item, so the flag has one meaning for every script.

## Quality checks

- `go test ./internal/check/ -count=1` passes; `TestOpenAPISpec` and `TestCheckResponseTypesMatchResults` pass after regeneration.
- `golangci-lint run --allow-parallel-runners ./internal/check/... ./internal/api/...`: 0 issues.
