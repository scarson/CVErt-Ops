# Test-suite audit, 2026-12-14

An audit of the tests that run by default in CVErt Ops (`go test ./...` and the Vitest suite in `web/`), ranked by what each finding costs, followed by fix plans and fix PRs to `dev`.

| File | What it holds |
|---|---|
| `CAMPAIGN.md` | The rules every session in the campaign follows: scope, test-run discipline, what a fix PR must show |
| `DECISIONS.md` | Decision log for Sam: each decision, the alternatives and the reason; items flagged for him at the top |
| `baseline-timings.md` | Per-package and per-test wall-clock from one timed run per package, with host conditions |
| `wave-1-timings.md` | The eight packages changed by the first fix PRs, run once each on `dev` after the merges: all pass. Explains why those package times are not a before-and-after measurement, and lists each PR's own timing pair |
| `wave-4-timings.md` | The five packages changed by the fourth wave (helper adoptions, lockout tests on the real store, container tests), run once each on `dev`: all pass. Case counts against wave 3, and one subtest whose name changes from run to run |
| `wave-5-timings.md` | The 18 packages changed by the fifth wave (golden feed servers, the `reroute` and `defaultlog` packages, the logger-swap fixes), run once each on `dev`: 17 pass at once, and `internal/api` fails one statement-timeout test because the Docker VM's clock ran fast against the host's; it passes after PR #500 makes that test measure its wait on the database's clock. Clock measurements, and case counts against wave 4 |
| `final-run.md` | The full-suite run on `dev` at the end of the campaign, 2026-12-25, `go test ./... -p 2` on the Windows host. Run 1 on `e5f571a6` failed 20 cases in four packages, all tests that depend on the host (line endings, the process time zone, a Windows file probe); one group was a product defect, API timestamps in the server's local zone. Run 2 on `8cc57416`, after PRs #601, #602 and #604, passed: 10,947 of 10,958 cases, 11 skipped |
| `review-pr-574-alert-and-notify-tests.md` | A read-only review of PR #574, a pull request from outside the campaign that carried the candidate-cap change and most of the held alert and notify units, and the campaign's reproduction of its case comparison and three breaks on `dev` after it merged |
| `wave-3-timings.md` | The packages changed by the third wave, run on `dev` after the corpus template was adopted: all pass. `internal/store`, `internal/api` and `internal/alert` across all three waves and the baseline, the other work on the host beside each run, and what now sets each package's time |
| `wave-2-timings.md` | The fifteen packages changed by the second wave of fix PRs, run on `dev` after the merges: all pass. `internal/alert`, `internal/api`, `internal/store` and `internal/merge` ran twice in a row each, with the other work on the host recorded beside them; lists what now sets each package's time |
| `inventory-<package-slug>.md` | Per-package inventory and findings, written by the session that owns the area |
| `FINDINGS.md` | Consolidated findings across all areas, ranked by cost, with the fix unit each one is assigned to |

Audited commit: `origin/dev` at `36c52358` (merge of PR #324, 2026-12-14).

## Areas and owners

| Area | Session | Packages and files |
|---|---|---|
| `api` | "Test audit: internal/api" | `internal/api` |
| `store-data` | "Test audit: store, merge, feeds" | `internal/store`, `migrations`, `internal/dbutil`, `internal/merge`, `internal/ingest`, `internal/feed/**`, `internal/version`, `internal/ecosystem`, `internal/fixstatus`, `dev/cmd/capture-feeds` |
| `alert-notify` | "Test audit: alert, notify, workers, small packages" | `internal/alert`, `internal/alert/dsl`, `internal/check`, `internal/notify`, `internal/worker`, `internal/retention`, `internal/secure`, `internal/audit`, `internal/auth`, `internal/ai`, `internal/config`, `internal/crypto`, `internal/doctor`, `internal/log`, `internal/metrics`, `internal/tier`, `cmd/cvert-ops` |
| `infra` | "Test audit: testutil and CI" | `internal/testutil` (sole owner), `docker` (the Compose test), `.github/workflows/ci.yml`, cross-package helper consolidation |
| `web` | "Test audit: Vitest suite" | `web/` test files and test setup |

## Tools

- Runner: `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted` (from PowerShell: `python C:/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted`). Every Go and Vitest run in the campaign goes through it. Read `--help` and `<subcommand> --help` before the first use.
  - `test-targeted go --cwd <worktree> --pkg ./internal/store --run TestCreateOrg --run 'TestListChannels/empty_org' --label <area>-<what>` runs exactly those names in one `go test -json` process and saves the log under `~/.local/state/test-targeted/logs/`. A name is anchored for you (`^TestCreateOrg$`), so `TestCreateOrg` does not also run `TestCreateOrgWithOwner`.
  - `test-targeted vitest --cwd <worktree>/web --file src/stores/__tests__/auth.test.ts -t "refreshes once"` does the same for Vitest. The worktree's `web/` needs `npm ci` first; the tool never installs.
  - The last four lines are always `STATUS:`, `CASES:`, `WALL:`, `LOG:`. `NOT_FOUND` means a requested name never ran (a mistyped name is not a pass). `ENV_FAIL` means a Docker or environment failure: rerun that call alone once and report both. `LOCK_TIMEOUT` means no database slot came free in 60 minutes and nothing ran.
  - A DB-backed Go run holds one of two host-wide slots (`test-targeted slots` lists the holders). Do not pass `--db-slots` or `--db no`. Never pass `--tags keptingest`: those tests read the kept full-ingest database and are out of scope (`CAMPAIGN.md` section 2).
  - `test-targeted cases --log <log>` lists the test cases in a log, subtests included. `test-targeted diff-cases --before <log> --after <log> [--rename-map <tsv>]` compares two case sets by name and status and is the evidence for "every removed or renamed case is accounted for" in a fix PR. `test-targeted timings --log <log> ...` prints per-package and slowest-test tables. `test-targeted output` prints one test's output from a log.
  - `--whole-package` exists for the orchestrator's per-wave checks. A child session uses it only when the orchestrator asks for that run.
- Timing tables from a saved log: `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-timing-report <file.jsonl> --out <dir>` reads a `go test -json` stream (it never runs a test) and writes per-test and per-package tables, a timeline, the serial tail and idle gaps. A parent test's time excludes its subtests, and a parallel test is not counted while paused. Use it on the baseline logs. Run it with `--help` first.
- Codex collaborator sessions: `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab`.

## Whole-suite counts

Run from the repository root at the audited commit. `dev/prototypes` is a separate module and is excluded.

| What | Count | Command |
|---|---|---|
| Go packages in the default build | 45, of which 40 have tests | `go list ./... \| wc -l` (needs `web/dist`); `go test -list '.*' ./... \| grep -c '^ok '` |
| Top-level Go tests in the default build | 3,685 tests and 1 fuzz target | `go test -list '.*' ./... > go-test-list.txt`, then `grep -cE '^Test' go-test-list.txt` and `grep -cE '^Fuzz' go-test-list.txt`. This builds and starts every test binary and lists its top-level tests without running a test body; package initialisation and `TestMain` do run. |
| `func Test...` declarations in source | 3,710 in 385 files | `grep -rcE '^func Test[A-Z_a-z0-9]*\(' --include='*_test.go' --exclude-dir=node_modules --exclude-dir=.claude --exclude-dir=prototypes . \| awk -F: '$2>0{f++; t+=$2} END{print t, f}'`. Higher than the line above because it counts each package's `TestMain` and the tests behind the `keptingest` build tag in `internal/alert`. |
| Packages that call `NewTestDB` | 16 | `grep -rlE 'NewTestDB\(' --include='*_test.go' --exclude-dir=node_modules --exclude-dir=.claude . \| xargs -n1 dirname \| sort -u \| wc -l` |
| `NewTestDB(` call sites | 1,797 | `grep -rcE 'NewTestDB\(' --include='*_test.go' --exclude-dir=node_modules --exclude-dir=.claude --exclude-dir=prototypes . \| awk -F: '{t+=$2} END{print t}'` |
| `SeedCorpus(` call sites | 20 | same command with `SeedCorpus\(` |
| Vitest spec files | 50 files, 696 tests | `find web/src -name '*.test.ts' -o -name '*.spec.ts' \| grep -v node_modules \| wc -l`; test count from the JSON report of `npx vitest run --reporter=json` (`numTotalTests`) |

Subtest counts are not in this table: `go test -list` and `grep` see only top-level functions. The number of test cases per package, subtests included, is taken from the `-json` baseline logs and is in `baseline-timings.md`.

## Inventory template

Each `inventory-<package-slug>.md` has these sections. Every count is followed by the command that produced it.

1. **Shape.** Test files, top-level tests, test cases including subtests (from the baseline log), `NewTestDB` and `SeedCorpus` call sites, `t.Parallel` coverage and the list of serial tests with the reason each is serial, `t.Setenv` and `CaptureDefaultLog` users, sleeps and polling loops, extra containers and `httptest` servers.
2. **Time.** Package wall-clock and elapsed from the baseline log, the 20 slowest top-level tests, time spent before the first test starts (container start and template migration), and for serial tests their summed elapsed.
3. **Fakes and helpers.** Each fake (HTTP server, LLM client, OIDC provider, mail sink) with where it is defined and how many tests use it. Each package-local helper that duplicates one in another package or in `internal/testutil`. Helpers in `internal/testutil` that the package could use and does not.
4. **Tests that cannot fail.** Tests that assert only what their own fake returned, tests with no assertion on the behaviour under test, tests whose assertion a broken implementation would still pass.
5. **Duplicates.** Tests with the same inputs and assertions as another test, and copy-pasted functions that are one table.
6. **Placement.** Behaviour of another package verified only here, and what it costs here.
7. **Findings table.** ID, category, cost, evidence, proposed fix, files touched, risk. Ranked by cost.
8. **Proposed fix units.** PR-sized, file-disjoint, with the findings each covers and whether it depends on a new `internal/testutil` helper.
