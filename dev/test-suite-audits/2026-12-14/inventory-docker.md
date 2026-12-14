# Inventory: the `docker` package (`docker/compose_test.go`)

Area `infra`, test-suite audit of 2026-12-14. Audited commit: `origin/dev` at `36c52358`. Baseline: the orchestrator's `docker.jsonl`, read with `test-timing-report --kind go`.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 1, 594 lines | `wc -l docker/compose_test.go` |
| Top-level tests | 13 | `grep -c '^func Test' docker/compose_test.go` |
| Cases with subtests | 26 (21 leaves, 5 parents) | baseline `summary.md`, "Run" |
| `t.Parallel` | every test and subtest | `grep -n 't.Parallel' docker/compose_test.go` |
| `t.Setenv`, `CaptureDefaultLog`, sleeps | none | `grep -nE 'Setenv\|CaptureDefaultLog\|time.Sleep' docker/compose_test.go` |
| `NewTestDB` | none; the package has no `TestMain` | `grep -n 'NewTestDB\|TestMain' docker/compose_test.go` |

What the tests start:

- **`docker compose config` subprocesses** (`renderCompose`, `compose_test.go:134`): 16 leaf tests render the development or production stack with a temporary env file. Ten expect the render to succeed and check the rendered JSON (settings that reach the app, both encryption keys, published ports, HSTS, shared memory); six expect it to fail and check the error text (a missing encryption key or app password, `compose_test.go:210-219,264-272`). The environment is trimmed to what the docker CLI needs (`dockerClientEnvironment`, `:154`), so the developer's shell cannot change the result. They need the docker CLI and its Compose plugin; they do not start containers.
- **Two Postgres containers** (`startInitializedPostgres`, `:487`), one per test: `TestAppRoleScriptCreatesRestrictedRoleWithConfiguredPassword` (`:503`) runs `docker/init-app-role.sh` with a password full of quoting hazards and checks the role's attributes and default privileges; `TestAppRoleScriptFailsInitializationWithoutPassword` (`:567`) checks that initialization stops without `APP_DB_PASSWORD`. Both use `testutil.OwnerOption` for the owner labels, and terminate their container in `t.Cleanup`, registered before the error check.
- **Static checks** (`TestProductionAppReceivesEverySetting`, `TestNoComposeFileHoldsAnAppPassword`, `TestContainerScriptsUseLFLineEndings`): file reads only.

## 2. Time

Package wall-clock 16.5 s in the baseline (run window 16.2 s, mean 4.9 tests in flight, no serial tail). The two container tests took 16.20 s and 15.63 s and ran alongside each other from the start; every render took 2.8 to 3.0 s with 16 of them starting at once; the static checks took under 0.05 s. CI: 18.8 s (run 48423949942) and 14.7 s (run 44216604353) inside `Test: Other`, where it runs in parallel with longer packages and is not on the critical path.

The two container tests decide when the package finishes. They need separate containers: the init script runs only when the data directory is first initialized, and the two tests need different environments for it. The renders ran entirely while the container tests were running (`baseline/docker.jsonl`); how much of each render's 2.9 s is contention between 16 simultaneous CLI processes, and whether they slow the container starts, the log does not show.

## 3. Fakes, helpers, duplicates, placement

- `startInitializedPostgres` starts its own container instead of `NewTestDB`, which is right: it tests the container's own initialization, which `NewTestDB`'s shared, already-initialized cluster cannot show.
- No duplicates found. The render tests are already tables with named subtests.
- `docker/smoke-test.sh`, run by CI's `stack-smoke` job (`.github/workflows/ci.yml:224-232`), is separate: it starts the production Compose stack and checks that it serves requests. It is not in the Go test run, and nothing in this package depends on it.

## 4. Does it belong in the default run?

Yes. It checks deployment artefacts that ship with the product (the Compose files, the init script), it costs 16 s, it runs in parallel with other packages in `go test ./...`, and the defects it guards against (a setting that does not reach the app, a production stack that publishes Postgres, an app role with `BYPASSRLS`) are security-relevant. Moving it behind a build tag would leave those checks to someone remembering to run them.

It needs the docker CLI with Compose. On a machine without it, the render tests fail rather than skip (no `exec.LookPath` check, `grep -n LookPath docker/compose_test.go` prints nothing). Every environment that runs the suite today has Docker, because the DB-backed packages need it too, so this is consistent with the rest of the suite and not proposed for change.

## 5. Findings

None with a cost worth a fix unit. One observation for the record:

| ID | Category | Cost | Evidence | Proposed fix | Files touched | Risk |
|---|---|---|---|---|---|---|
| INFRA-24 | performance | none on the critical path; 16 s per run, set by two container tests running in parallel | section 2 | none | — | — |

Counts checked by the Astra collaborator (13 top-level tests, 26 cases, 21 leaves, 16 Compose invocations, two containers).
