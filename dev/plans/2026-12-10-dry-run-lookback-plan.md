# Plan: alert-rule dry-run with a look-back window, for saved and unsaved rules

Date: 2026-12-10. Author: Claude, for Sam. Status: approved for execution by Sam on 2026-12-10, with the codex plan review findings (`dev/plans/reviews/2026-12-10-feature-plans.codex-review.md`) applied.

## 1. Goal

Before saving an alert rule, a user should see how noisy it would be: "in the last 90 days this rule would have matched 37 CVEs, about 3 a week; 2 of them are in CISA KEV; 30 are high or critical". That number lets them tune the rule before it pages anyone, which is the main defence against alert fatigue (PLAN.md §10.3 explains why fatigue matters). `dev/deferred-features.md` §1.4 (alert rule dry-run sidebar) sketches the UI for this; this plan builds the API it needs. There is no rule-builder UI today (PLAN.md §20.2), so this plan is API-only.

Today `POST /api/v1/orgs/{org_id}/alert-rules/{id}/dry-run` (`internal/api/alert_rules.go` `dryRunHandler`, `internal/alert/evaluator.go` `Evaluator.DryRun`) takes no body, works only for a saved rule, and returns `match_count`, `candidates_evaluated`, `partial` and up to 10 `sample_cves` for the rule against the current corpus.

## 2. Design

### 2.1 Requests

- Saved rule: `POST .../alert-rules/{id}/dry-run` accepts an optional JSON body `{ "lookback_days": <int> }`. With no body, or no `lookback_days`, the response is exactly today's.
- Unsaved rule: new `POST .../alert-rules/dry-run` (viewer+, like validate), body `{ "logic", "conditions", "watchlist_ids", "lookback_days" }` with the same field rules as `validate` (`validateRuleBody`). It parses and validates with `parseDSL` (as `validateAlertRuleHandler` does), checks watchlist ownership with `ValidateWatchlistsOwnership` (as create does), compiles with the caller's org ID and watchlist IDs, and runs the same evaluation as the saved path.
- 422 contract for the unsaved endpoint, exact:
  - DSL errors: RFC 9457 problem `errors[]` entries at `body.logic` and `body.conditions[i]` (the locations `validate` uses).
  - A malformed watchlist UUID: `body.watchlist_ids[i]`.
  - A watchlist the org does not own: 422 at `body.watchlist_ids`, the same status and location rule create returns.
  - `lookback_days` out of range: `body.lookback_days`.
- Scoped API keys: a `watch`-scope API key (from `dev/plans/2026-12-10-scoped-api-keys-plan.md`, if merged first) is **denied** the unsaved dry-run endpoint. Add the route to that plan's route inventory with disposition `deny`. If the scoped-key work has not merged when this branch rebases, there is no inventory yet; note that in the PR.
- Route order: register `/alert-rules/dry-run` so chi does not read `dry-run` as an `{id}` (static segment before the parameter route, or confirm chi's precedence with a test).
- `lookback_days`: integer 1–365. Outside: 422 at `body.lookback_days`.

### 2.2 Look-back semantics

- The look-back counts CVEs that match the rule **now** and whose `date_published` is within the window `[since, now]`, where `now` is one clock value read once per request (from the injected clock) and `since = now - lookback_days days`. Both bounds come from that one value; do not call `now()` in SQL. CVEs with a `date_published` after `now` (feeds sometimes send future dates) are excluded. CVEs with NULL `date_published` are not counted, and the response does not report how many there are; the OpenAPI description states this.
- This is an estimate from current data, not a replay: CVErt Ops keeps no history of each CVE's past field values, so a CVE scored critical now counts as critical even if it was published unscored, and a CVE that matched in the past but no longer does is not counted. The response says so in a fixed `basis` string, `"current_data_published_in_window"`, and the OpenAPI description explains it.
- Response adds, when `lookback_days` is given:

```json
"lookback": {
  "days": 90,
  "since": "2026-09-11T00:00:00Z",
  "basis": "current_data_published_in_window",
  "total": 37,
  "per_week": [{"week_start": "2026-09-07", "count": 3}, ...],
  "by_severity": {"critical": 5, "high": 25, "medium": 6, "low": 1, "none": 0, "unknown": 0},
  "in_cisa_kev": 2,
  "samples": [{"cve_id": "CVE-2026-1234", ...}]
}
```

- `per_week` has one entry per ISO week (Monday, UTC) from the week containing `since` through the current week, including zero weeks, so a client can draw it without filling gaps.
- Severity buckets compare `lower(severity)` (feeds send mixed case, implementation-pitfalls.md ARCH-46); a NULL or unrecognised value counts as `unknown`.
- `match_count` and the top-level `sample_cves` keep their current meaning and selection, unchanged, with or without a look-back. The look-back block carries its own `samples`: up to 10 matches from the window, ordered `date_published DESC, cve_id DESC`, in the same item shape as `sample_cves`.

### 2.3 Evaluation

- The look-back adds `cves.date_published >= $since` to the compiled rule's WHERE for the look-back query, which narrows the candidate set and keeps it under the 5,000-candidate fail-closed cap more often.
- Counts are computed in Go over the candidate rows **after** `dsl.ApplyPostFilters`, because regex conditions are post-filtered in Go and a SQL `COUNT`/`GROUP BY` would count rows the regex rejects. The candidate query for dry-run therefore selects `date_published`, `severity` and `in_cisa_kev` beside the columns it selects today (add a dry-run variant of `candidateQuery`; do not widen the realtime/batch evaluator's query).
- If the look-back query exceeds the cap, the look-back block reports `partial: true` and no counts (fail closed, as the whole-corpus dry-run does today). The whole-corpus part is unchanged.
- Transactions: both dry-run paths (saved and unsaved) use a **read-only, org-scoped** transaction: `BeginTx` with `ReadOnly: true`, then `SET LOCAL app.org_id` for the caller's org, the pattern of `withOrgRawTxOptions` and `withOrgSnapshotTx` in `internal/store/store.go`. Do **not** use RLS bypass (`app.bypass_rls`) for dry-run: the unsaved endpoint runs caller-supplied conditions from an API handler, and CLAUDE.md forbids the worker bypass from handlers. The CVE tables are global and readable under org scope; the watchlist join reads only the caller's org's rows. A read-only transaction makes PLAN.md §10.6's "dry-run must not persist to `alert_events`" a property the database enforces. Tests: an attempted write inside the dry-run transaction fails; through the handler, an unsaved dry-run that names another org's watchlist returns the 422 described in 2.1; at the evaluator level, run as the restricted application role (not a superuser or bypass role), a rule compiled with another org's watchlist ID and run in the caller's org-scoped dry-run transaction matches no CVEs through that watchlist.
- Time limit: pass an explicit statement timeout of 10 s to the dry-run transaction (today it passes 0 and inherits `DB_STATEMENT_TIMEOUT_MS`). A timeout answers 503 with problem type `urn:cvert:error:dry_run_time_limit`.
- Concurrency: the unsaved endpoint lets any viewer run full-corpus queries with arbitrary conditions. Limit concurrent dry-runs server-wide to 2 with a semaphore (as `check.go` limits checks to 1); a refused request answers 503 with `Retry-After: 1`. Apply it to both dry-run endpoints. The per-org rate limiter still applies.

### 2.4 Not in scope

Rule-builder UI; replaying historical state; per-channel delivery estimates (debounce batching makes alerts ≠ notifications; the response counts matches, and the OpenAPI description says so).

## 3. Tasks

Each task is test-first. Use `testutil.SeedCorpus` for evaluation tests, setting a deterministic "now" where the code allows (inject a clock into the dry-run path rather than depending on wall time, so window boundaries are testable).

1. **Look-back aggregation.** Pure function: given post-filtered rows (`cve_id`, `date_published`, `severity`, `in_cisa_kev`), `since`, `now` → the `lookback` block. Table tests: ISO week boundaries (Sunday/Monday, year boundary), zero weeks included, mixed-case severity, NULL severity, rows with NULL dates excluded, rows dated after `now` excluded, a row exactly at `since` included, `samples` order and the 10 cap.
2. **Read-only org-scoped dry-run transaction with timeout.** New helper following `withOrgRawTxOptions`; test that a write fails inside it; test the timeout maps to the 503 problem type (use a tiny timeout and `pg_sleep` inside the test transaction, not in production code).
3. **Evaluator look-back.** `Evaluator.DryRun` gains a look-back option; dry-run candidate query variant; cap handling. Tests with `SeedCorpus`: totals equal a hand-computed count for a simple rule; a regex rule's counts exclude rows the regex rejects; cap exceeded → partial with no counts.
4. **Unsaved-rule evaluation entry point.** Evaluator function taking a compiled rule (no rule ID), used by the new endpoint. Test that it never writes `alert_events` (count rows before and after).
5. **Handlers and routes.** Body parsing for the saved endpoint (empty body still works), the unsaved endpoint, the exact 422 contract in 2.1, semaphore 503, OpenAPI spec entries (`internal/api/openapi_spec.go`, `openapi_security.go`), and the scoped-key route inventory entry (deny) if that inventory exists. Handler tests, including cross-org isolation for the unsaved endpoint and a check that the top-level `sample_cves` is the same with and without `lookback_days`.
6. **Docs.** PLAN.md §10.6 (both endpoints, look-back semantics, read-only transaction, limits) and Appendix B routes; `dev/deferred-features.md` §1.4 updated to point at the endpoint.
7. **pitfall-check** skill on the evaluator changes.

## 4. Verification

- Targeted: `go test ./internal/alert/... ./internal/api/... -count=1 -run 'DryRun|Lookback'`.
- `golangci-lint run --allow-parallel-runners`.
- Before the PR: `go test ./... -count=1 -timeout=600s` once.

## 5. Execution notes

- Branch from local `dev`; PR to `dev`. New code files start with two `ABOUTME:` lines.
- No migration.
- Add an entry to `dev/implementation-log/` per commit, as `dev/implementation-log/README.md` describes.
