# Cross-tab refresh lock and 30-second grace window

> **Date:** 2026-12-13
> **Branch:** `claude/heuristic-moser-6846ad`
> **Follows:** the atomic refresh consume and grace-window re-sign (PR #295), recorded in PLAN.md section 7.1

## What was built

Tabs of one browser share one refresh cookie. Before this change the SPA single-flighted refresh only within a tab, so two tabs whose access tokens expired together refreshed concurrently and relied on the server's grace window.

| Change | File |
|---|---|
| Refresh runs under the Web Lock `cvert-ops-refresh`. A tab that gets the lock first calls `/api/v1/auth/me` and refreshes only if that fails, so a tab that waited behind another tab's refresh reuses the new cookies. The in-tab single-flight (`refreshPromise`) is kept, so one burst of 401s takes the lock once. | `web/src/lib/api/client.ts` |
| The probe and refresh made under the lock abort after 15 seconds. A tab stops waiting for the lock after 45 seconds in total (across every holder ahead of it), then makes one `/auth/me` probe, which succeeds if another tab refreshed meanwhile; it never refreshes alongside the holder. A lock-manager refusal (for example `SecurityError`) refreshes without the lock. Without `navigator.locks`, the SPA refreshes as before: no lock, no time limits. | `web/src/lib/api/client.ts` |
| Vitest tests use a queueing fake `LockManager` (grants in order, honours `signal`) and a shared fake backend (one cookie jar), with one fresh client module per simulated tab. | `web/src/lib/api/__tests__/client.test.ts` |
| `gracePeriod` reduced from 60 to 30 seconds, with a boundary test: a token used 25 s ago takes the grace path, one used 35 s ago takes the theft branch. | `internal/api/auth.go`, `internal/api/auth_test.go` |
| PLAN.md section 7.1: the client lock and its limits, the 30-second window, its accepted cost, and Sam's sign-off on the grace-window re-sign with RFC 9700, WorkOS, Okta and Auth0 as sources. | `PLAN.md` |
| Retention comments call the 60-second refresh-token cutoff a retention margin past expiry, longer than the grace window. The cutoff is unchanged. | `internal/retention/runner.go`, `internal/store/retention.go` |

## Decisions

- Sam approved the 30-second window on 2026-12-13 (relayed by the coordinating session). Accepted cost: a refresh the server commits but whose response never reaches the browser leaves the used token in the cookie jar; presented more than 30 seconds after its use, it takes the theft branch and every session ends.
- The probe is `/auth/me` rather than a retry of the original request: the refresh promise is shared by every request in the burst, and `/auth/me` is allowed during a forced password change.
- An acquisition timeout never falls back to an unlocked refresh: a tab that gives up waiting only probes `/auth/me`, because the holder may still be refreshing and an overlapping refresh is what the lock prevents.
- Declined review point: the order of the three-case list in PLAN.md section 7.1 (version mismatch listed before used-token handling) predates this change.
- Declined review point: a test of exactly 30.000 seconds. Wall-clock backdating cannot make it reliable; 25 s and 35 s catch any window outside that range.

## Quality checks

- `cd web && npm run test:unit`: 48 files, 676 tests pass. `npm run lint` and `npm run type-check`: clean.
- `go test ./internal/api/... -run Refresh -count=1`: pass (17 tests). The boundary test failed against the 60-second constant before the change.
- `golangci-lint run --allow-parallel-runners` on `internal/api`, `internal/retention`, `internal/store`: 0 issues.
- Codex reviews (`gpt-6.3-astra`, three rounds in one session; each exited 0 with a `## Findings` block). Round 1: seven findings (unbounded lock hold, lost-response cost of 30 s, test isolation and coverage, PLAN.md wording, boundary values, retention comments); all fixed except the two declined points above. Round 2: four (lock wait on a suspended holder, time limit leaking into the unlocked path, two PLAN.md wording points); all fixed. Round 3: one (the 45-second wait covers the whole queue); comment corrected and a post-timeout probe added. A first launch of round 3 failed to start `node` and was rerun.
