# Inventory: test jobs in `.github/workflows/ci.yml`

Area `infra`, test-suite audit of 2026-12-14. Audited commit: `origin/dev` at `36c52358`.

The workflow runs on pushes to `main` and on pull requests to `main` only (`.github/workflows/ci.yml:3-7`). PRs to `dev` get no CI. Any change proposed here is verified by reasoning and by Sam's next `dev` to `main` PR; nobody in this campaign opens or pushes to one (`CAMPAIGN.md` section 10).

## 1. Jobs

| Job | Steps that cost time | Test command | Timeouts |
|---|---|---|---|
| `lint` | frontend build, `golangci-lint` v2.15.0 (`govet` enabled, `.golangci.yml:11`) | — | job 15 min |
| `test-api` (matrix `A-I`, `J-Z`) | frontend build, `go vet ./internal/api/...`, tests | `go test -race -count=1 -timeout=1800s -run '^Test[A-I]'` (or `[J-Z]`) `./internal/api/...` (`ci.yml:74`) | job 15 min, `go test` 30 min |
| `test-store` (matrix `A-I`, `J-Z`) | `go vet ./internal/store/...`, tests | the same shape over `./internal/store/...` (`ci.yml:102`) | job 15 min, `go test` 30 min |
| `test-other` | frontend build, `go vet ./...`, tests | `go test -race -count=1 -timeout=900s $(go list ./... \| grep -v '/internal/api$\|/internal/store$')` (`ci.yml:135-136`) | job 15 min, `go test` 15 min |
| `govulncheck` | frontend build, `go install golang.org/x/vuln/cmd/govulncheck@latest`, scan | — | job 15 min |
| `test-web` | `vue-tsc`, lint, `vitest run`, generated-types check | — | job 15 min |
| `build`, `build-web`, `stack-smoke` | builds; `stack-smoke` runs `docker/smoke-test.sh` | — | job 15 min |

Every Go test job sets `TESTCONTAINERS_RYUK_DISABLED: "true"` (`ci.yml:76,104,138`).

In a checkout without `web/node_modules`, `go list ./...` lists 45 packages and `test-other` runs 43 of them (`go list ./... \| grep -v '/internal/api$\|/internal/store$' \| wc -l`). CI installs `web/node_modules` before listing (`ci.yml:124-136`), and the npm package `flatted` ships a Go package (`web/node_modules/flatted/golang/pkg/flatted`), so in CI the list has 46 and `test-other` compiles 44; `flatted` has no tests (`baseline/go-test-list.txt:3733`). `internal/store/generated` is in both the store shards' `./internal/store/...` and `test-other`; it has no tests, so this costs only a compile.

## 2. Durations from run history

`gh run list --workflow CI --limit 12 --json databaseId,conclusion,headBranch,event,createdAt,displayTitle`, then for each successful run `gh run view <id> --json jobs --jq '.jobs[] | "\(.name)\t\(.conclusion)\t\(((.completedAt|fromdateiso8601)-(.startedAt|fromdateiso8601)))s"'`. Seconds:

| Run (date) | Other | API A-I | API J-Z | Store A-I | Store J-Z | Web | Lint | Longest |
|---|---|---|---|---|---|---|---|---|
| 48423949942 (2026-12-09) | 299 | 271 | 209 | 109 | 185 | 51 | 111 | Other |
| 44218524844 (2026-11-18) | 357 | 252 | 243 | 146 | 192 | 109 | 205 | Other |
| 44217732976 (2026-11-18) | 356 | 340 | 338 | 138 | 152 | 149 | 159 | Other |
| 44215792574 (2026-11-18) | 281 | 332 | 298 | 144 | 184 | 88 | 177 | API A-I |
| 43393699702 (2026-11-13) | 268 | 274 | 241 | 115 | 166 | 42 | 103 | API A-I |
| 43393363524 (2026-11-13) | 267 | 221 | 249 | 117 | 170 | 57 | 66 | Other |
| 43392053394 (2026-11-13) | 263 | 263 | 170 | 105 | 171 | 74 | 71 | tie |

**Critical path.** `Test: Other` was the longest job in 4 of 7 runs, `Test: API (A-I)` in 2, and they tied once; the two are within 30 s of each other in most runs. Shortening only one of them moves the critical path to the other.

**Where a test job's time goes.** Per step (`gh run view <id> --json jobs --jq '... .steps[] ...'`), runs 48423949942 and 44217732976:

| Job | Frontend build | `go vet` | `go test` |
|---|---|---|---|
| Other | 7, 73 | 72, 64 | 207, 202 |
| API A-I | 9, 85 | 64, 63 | 185, 169 |
| API J-Z | 7, 86 | 53, 66 | 137, 166 |
| Store A-I | — | 34, 43 | 65, 80 |
| Store J-Z | — | 47, 33 | 127, 102 |

The frontend build varies between 7 and 86 s with the npm cache. `go vet` takes 33 to 72 s in every test job, and its work is not reused by `go test -race` (different build configuration). It runs six times per workflow: `golangci-lint`'s `govet` in `lint`, `./internal/api/...` in both API shards, `./internal/store/...` in both store shards, and `./...` in `test-other`, which vets api and store a third time. `go test` also runs its own subset of vet checks before every test binary (Go 1.27 `src/cmd/go/internal/test/test.go:654-690`), which is not the full set.

`golangci-lint`'s `govet` is not a full substitute for `go vet` here, checked against the pinned sources (Astra review): it analyzes test files by default and this repository does not exclude them (`.golangci.yml:81-85` relaxes only `exhaustruct` and `errcheck`), but its default analyzer set differs from `go vet`'s (it adds `inline` and leaves out `loopclosure` for Go 1.22 and later; golangci-lint v2.15.0 `pkg/golinters/govet/govet.go:116-153,196-200` against Go 1.27.5's vet suite), and it excludes generated store code and npm sources from its reports (`.golangci.yml:69-74,87-90`). So one standalone `go vet ./...` should stay; the four per-shard runs repeat it.

**Inside `Test: Other`.** Package times from the log of run 48423949942 (`gh run view 48423949942 --log \| grep -E '\s(ok\|FAIL)\s'`): `internal/alert` 133.4 s, `internal/check` 114.6 s, `internal/merge` 40.2 s, `internal/notify` 28.0 s, `internal/testutil` 27.2 s, `cmd/cvert-ops` 23.6 s, `docker` 18.8 s, everything else 15 s or less. The packages run in parallel (`go test`'s default `-p` is the runner's CPU count), so the 207 s test step is roughly compilation with `-race` plus the longest package, `internal/alert`.

## 3. Shard balance

| Shard | Top-level tests | Summed test time, local baseline (s) | CI package time, run 48423949942 (s) |
|---|---|---|---|
| API A-I | 544 | 487.7 | 108.0 |
| API J-Z | 655 | 498.4 | 74.4 |
| Store A-I | 281 | 153.7 | 29.5 |
| Store J-Z | 376 | 249.4 | 77.8 |

Counts: `awk '/^Test/{buf[n++]=$1; next} /^ok /{for(i=0;i<n;i++) print $2" "buf[i]; n=0}' baseline/go-test-list.txt`, grouped by package and by `^Test[A-I]` or `^Test[J-Z]`. Summed time: each package's `tests.tsv` from `test-timing-report`, leaf durations plus parent exclusive time, grouped by the top-level test's first letter. Every `Test` name in both packages starts with an upper-case letter after `Test` (`grep -hoE '^func (Test|Fuzz|Example)[^(]*' internal/api/*_test.go internal/store/*_test.go \| grep -vE '^func Test[A-Z]'` prints nothing), so the two filters cover every test.

The API shards hold a similar amount of summed test time, but A-I takes longer in CI (34 s more package time in run 48423949942, 62 s more job time). The four serial `SeedCorpus` tests in `internal/api` are all in A-I (`TestCheckIntegration_GoldenCorpus`, `TestCheckIntegration_GoldenCorpusNoCursors`, `TestCVEs_KEVFieldsOnSeededCorpus`, `TestGetCVEFixStatus_SeededCorpus`), and they pause every parallel test while they run (`inventory-seedcorpus.md` section 2). In the store shards, two of the three serial seeds are in J-Z (`TestReadCheckCandidates_*`) and one in A-I (`TestExecuteDSLQuery_EmptySeverityLists`), and J-Z is the slower store shard. Where the serial seeds fall is a plausible cause of the imbalance, consistent in both packages; the logs do not show it is the only one. Removing the `t.Setenv` and adding the corpus template (`inventory-seedcorpus.md` section 6) should even the shards out without changing the filters. Re-measure after those land before changing the split.

## 4. What `-race` costs

Run history has only `-race` runs, so the cost of `-race` in CI cannot be measured from it. The local baseline is without `-race` but on a different machine (Windows, Docker Desktop's VM, a host shared with other sessions), so comparing the two mixes the race detector with the hardware and the Docker setup. Package times, local baseline against CI run 48423949942:

| Package | Local, no race (s) | CI, race (s) | CI / local |
|---|---|---|---|
| `internal/alert` | 349.5 | 133.4 | 0.4 |
| `internal/api` | 138.7 | 108.0 (A-I) + 74.4 (J-Z) | — |
| `internal/store` | 76.3 | 29.5 (A-I) + 77.8 (J-Z) | — |
| `internal/merge` | 38.1 | 40.2 | 1.1 |
| `internal/check` | 7.0 | 114.6 | 16.5 |
| `internal/alert/dsl` | 0.9 | 5.2 | 6.0 |

What can be said: the DB-backed packages run as fast or faster in CI, because Postgres on a Linux runner is faster than in Docker Desktop's VM on this host. `internal/check`, which starts no database, is 16.5 times slower in CI; the hardware difference is unlikely to explain that much for a package that only computes, and the race detector's overhead could. That is an inference; only a controlled comparison (the same machine with and without `-race`) shows it. `internal/check` (owned by the `alert-notify` session) is the second-longest package of `Test: Other` and would become the longest once the corpus template shortens `internal/alert`. That is worth a look by its owner: which of its 857 cases are expensive under the race detector, and why.

What cannot be said without a non-race CI run: how much of any other package's CI time is the race detector. Not proposed: removing `-race`. If Sam wants the number, one `workflow_dispatch` run of the same jobs without `-race` would give it; the workflow has no `workflow_dispatch` trigger today.

## 5. `TESTCONTAINERS_RYUK_DISABLED=true`

Consequences, from `docs/testing/testcontainers-leftover-containers.md` and the code:

- No reaper container starts, so no reaper start time and no reaper failure mode in CI.
- A test binary killed by its `-timeout` leaves its shared Postgres container (and any SMTP container) running until the runner is torn down. Runners are ephemeral (`ci.yml:133`), so nothing outlives the job. Within the job, the next test binary's owner sweep (`owner.go:57`) removes containers whose owner has exited, because the labels are set in CI as everywhere.
- `TestRyuk_ReapsOrphanedContainers` is skipped (`internal/testutil/ryuk_test.go:27-29`), so the Ryuk path is verified only on developer machines.
- `test-web` is a test job too, but starts no containers, so the setting does not apply to it.

None of these is a problem for CI. The setting can stay.

## 6. Timeouts

The `go test` timeouts are at or above the job's 15-minute limit: 1,800 s in the API and store jobs, 900 s in `test-other` (`ci.yml:74,102,136`), which leaves no room for checkout, setup and the build steps before it. A stuck test binary is therefore ended by the runner cancelling the job, and `go test` never prints the goroutine dump it prints when its own timeout fires. Run 43387539199 (2026-11-13) is an example: `Test: Other` was cancelled at 922 s with `The operation was canceled` and no test output naming a test (`gh run view 43387539199 --log \| grep 'Test: Other' \| tail`); the cancellation alone does not show which test, or whether a test hung at all. `-timeout` applies to each test binary from the start of its tests (Go 1.27 `src/testing/testing.go:2600-2605`), and before the binary starts the job has spent its checkout, setup, frontend build, `go vet` and `-race` compile time, up to about 4 minutes in the step table above. Proposal INFRA-20: `-timeout=10m` as a first value (the figure `CLAUDE.md` uses for the full suite), checked against the latest-starting binaries under `-race` in the next run, so a stuck binary is more likely to fail with a stack dump before the job limit.

## 7. Requests from the `internal/api` inventory

- **Shard balance.** The api inventory projects 94.8 s of serial time in `^Test[A-I]` against 6.4 s in `^Test[J-Z]`, all of it the four seeding tests and other serial tests that fall in A-I, and recommends reassessing the split from CI logs only after the corpus tests leave the serial phase. That agrees with INFRA-19.
- **`-parallel` (API-9).** `go test`'s `-parallel` defaults to `GOMAXPROCS`: 24 on this host, 4 on GitHub's public-repository runners (4 vCPUs). If the DB tests spend much of their time waiting on Postgres, 4 leaves the runner idle; whether they do is not known (the api inventory says so). More parallel tests also mean more connections and more Argon2 memory per process under `-race`. Proposed experiment before any `ci.yml` change, with the orchestrator's agreement for whole-package runs: `internal/api` through the runner at `--parallel 4`, `8` and `24` on the same revision and in one session, after the corpus-template units land (the baseline predates them), and the same with `--race`, recording memory as well as time. If the package's wall-clock depends strongly on `-parallel`, a `-parallel 8` in `ci.yml` is worth one `main` run to check; local runs cannot show the runner's memory limit, and the `main` run can.
- **`automemlimit` (AN-41).** Not a `ci.yml` matter: see `inventory-internal-testutil.md` section 7.

## 8. Should `test-other` be split?

Not yet. Its test step is about compile time plus its longest package (`internal/alert`, 133 s in CI), and splitting the job would run the `-race` compile, checkout, Go setup and frontend build twice. After the corpus template lands, `internal/alert` should drop well below `internal/check` (114.6 s), and the job's test step would be bounded by `internal/check` instead; the saving would come from the packages, not the split.

If a split is still wanted after re-measuring, a rule that does not depend on test names: by whether the package starts a container, read from the code (`grep -rlE 'testutil\.Run\(m\)|os\.Exit\(Run\(m\)\)' --include='*_test.go'` gives the 16 DB-backed packages; `docker` also starts containers). That keeps every Docker user in one job and puts `internal/check`, the longest package without a database, in the other. It changes when a package gains or loses `testutil.Run`, which is the property that matters for Docker load, and never when a test is renamed.

## 9. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files touched | Risk |
|---|---|---|---|---|---|---|
| INFRA-18 | performance | 33 to 66 s in each of the four API and store shard jobs, one of which (`API A-I`) is often the critical path | section 2, step table | remove the per-shard `go vet` steps (`ci.yml:71,99`); keep `go vet ./...` in `test-other` (`ci.yml:128`) as the one full standalone vet, because `golangci-lint`'s `govet` runs a different analyzer set | `.github/workflows/ci.yml` | low; verified by the next `dev` to `main` PR. `Test: Other` keeps its vet time, so the critical path gains only where an API shard was longest |
| INFRA-19 | performance | the A-I API shard runs about 34 s (package) to 62 s (job) longer than J-Z in CI; `Test: API (A-I)` is the critical path in some runs | section 3 | no workflow change: INFRA-1 and INFRA-2 remove the serial seeds that probably cause most of it; re-measure after | — | — |
| INFRA-20 | inconsistency | a stuck binary costs the whole 15 minutes and leaves no stack dump | section 6, run 43387539199 | `-timeout=10m` in the three Go test jobs, checked in the next run | `.github/workflows/ci.yml` | low |
| INFRA-21 | performance | `internal/check` 114.6 s in CI against 7.0 s locally, possibly the race detector (not shown by a controlled comparison) | section 4 | the `alert-notify` session profiles `internal/check` under `-race` | `internal/check` tests (not `infra`) | — |
| INFRA-22 | inconsistency | the vulnerability scanner version is not pinned, so a scan can change between two runs of the same commit | `ci.yml:162` (`govulncheck@latest`); `golangci-lint` is pinned (`ci.yml:37`) | pin `govulncheck` to a version | `.github/workflows/ci.yml` | low |
| INFRA-23 | performance | 7 to 86 s per job (measured in the three test jobs that build it), in five job definitions, six executions with the API matrix | frontend build in `lint`, both API shards, `test-other`, `govulncheck`, `build` | leave for now: `web/embed.go` needs `web/dist` to compile; a shared build artefact would add a job dependency and upload/download time. Re-measure after INFRA-18 | — | — |

## 10. Proposed fix unit

One PR, `.github/workflows/ci.yml` only: INFRA-18, INFRA-20 and INFRA-22. Its body says that CI runs only for `main`, so the change is checked by reading it and by Sam's next `dev` to `main` PR. It should land after the corpus-template units, so that the next `main` run measures the jobs with both changes and the shard question (INFRA-19) can be answered from one run.
