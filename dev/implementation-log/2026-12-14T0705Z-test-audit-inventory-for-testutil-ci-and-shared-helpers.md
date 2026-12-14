# Test audit inventory for testutil, CI and shared helpers

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-infra-e3d524`
> **Campaign:** test-suite audit of 2026-12-14, area `infra` (rules: `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` in the orchestrator's branch)

## What was built

| File | What it holds |
|---|---|
| `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` | every exported `internal/testutil` helper with call sites per package; the package's own tests and their cost; helpers duplicated across packages, by name and by job; which helpers cannot move into `testutil` because of import cycles; findings and fix units |
| `dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` | the parts of database setup per binary and per `NewTestDB` call, what the baseline shows for each, candidate changes, and a measurement plan of at most six runs |
| `dev/test-suite-audits/2026-12-14/inventory-seedcorpus.md` | what a `SeedCorpus` call costs and why, every call site, `minFeeds` today, three designs, and the recommended corpus template with the properties it must keep and how each is tested |
| `dev/test-suite-audits/2026-12-14/inventory-ci.md` | the CI test jobs, durations from seven successful runs, critical path, shard balance, what can and cannot be said about `-race`, Ryuk being off, timeouts, and whether to split `Test: Other` |
| `dev/test-suite-audits/2026-12-14/inventory-docker.md` | the Compose test package: what it starts, what it costs, and why it stays in the default run |

## Key findings

- **Serial corpus seeding is the largest fixed cost in the run.** `SeedCorpus` calls `t.Setenv` for an NVD key that the golden fetch never uses (one request, so the limiter never waits), which makes all 19 callers serial. A seed in a quiet package takes about 13.7 s, about 40% of it MSRC's and Red Hat's limiter waits; the same seed takes up to 36 s in `internal/alert`. The 19 seeding tests are 369.4 s of serial time per one-package-at-a-time run: `internal/alert` 190 of 349 s, `internal/api` 79 of 138 s, `internal/store` 48.5 of 76 s.
- **Recommended:** remove the `t.Setenv` first, then a corpus template database per test binary, owned by the shared cluster, seeded once through the real pipeline with an error-returning seed (no `t.Fatalf` inside the `sync.Once`), and cloned per test, with an equivalence test against a direct seed that lists clock-written columns explicitly.
- **`NewTestDB` never closes the two `*sql.DB` handles** that `store.New` opens, so each call leaves two handles and their connection-opener goroutines alive until the binary exits.
- **CI:** `Test: Other` and `Test: API (A-I)` alternate as the critical path. The A-I API shard is slower because all four serial api seeds fall in it. `go vet` runs six times per workflow, 33 to 72 s in each test job; the four per-shard runs can go, but one standalone `go vet ./...` must stay, because `golangci-lint`'s `govet` runs a different analyzer set. The `go test` timeouts are at or above the job limit, so a stuck binary ends without a stack dump. `internal/check` takes 7 s locally and 115 s in CI, possibly the race detector.

## Gotchas discovered

- The campaign's same-name duplicate count overstates real duplication: of 19 names defined more than once, 6 are the same job (`strPtr`, `boolPtr`, `floatPtr`, `countPendingDeliveries`, `mustCreateAlertRule`, `readSentinel`), and the pointer helpers need no shared helper because Go 1.26+ `new(expr)` replaces them.
- Most helpers in feed adapter packages cannot move into `testutil`: `testutil` imports those packages for `SeedCorpus`, so their internal tests would form an import cycle.
- A parent test's exclusive time is where a seed shows up in `test-timing-report` output: the seed runs in the parent before its subtests, and the report's "idle gaps" are that time.
- `SeedCorpus`'s per-feed log lines, timestamped by `go test -json`, split a seed by feed without any new run.
- In CI, `go list ./...` also finds a Go package inside `web/node_modules` (the npm package `flatted`), because CI installs node modules first; it has no tests.

## Quality checks

- Inventory only; no code changed and no tests run. Timings come from the orchestrator's baseline logs and from `gh run view` over CI history.
- Reviewed with the Astra collaborator (`codex-collab` session `cvert-testaudit-infra`, `gpt-6.3-astra`, high effort, read-only): design review in turn 1; file review in turn 2, which found wrong counts (testutil file and test counts, raw-insert and pointer-helper totals), an unsafe value-based timestamp rule in the proposed equivalence test, a cross-clock assertion, and the `go vet` coverage difference. All of its findings were applied.
