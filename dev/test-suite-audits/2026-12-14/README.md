# Test-suite audit, 2026-12-14

An audit of the tests that run by default in CVErt Ops (`go test ./...` and the Vitest suite in `web/`), ranked by what each finding costs, followed by fix plans and fix PRs to `dev`.

| File | What it holds |
|---|---|
| `CAMPAIGN.md` | The rules every session in the campaign follows: scope, test-run discipline, what a fix PR must show |
| `DECISIONS.md` | Decision log for Sam: each decision, the alternatives and the reason; items flagged for him at the top |
| `baseline-timings.md` | Per-package and per-test wall-clock from one timed run per package, with host conditions |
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

- Runner: `test-targeted` (absolute path and `--help` summary are added here when the toolsmith delivers it). Every Go and Vitest run in the campaign goes through it.
- Codex collaborator sessions: `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab`.

## Whole-suite counts

Run from the repository root at the audited commit. `dev/prototypes` is a separate module and is excluded.

| What | Count | Command |
|---|---|---|
| Go packages in the default build | 45, of which 40 have tests | `go list ./... \| wc -l` (needs `web/dist`); `go test -list '.*' ./... \| grep -c '^ok '` |
| Top-level Go tests in the default build | 3,685 tests and 1 fuzz target | `go test -list '.*' ./... > go-test-list.txt`, then `grep -cE '^Test' go-test-list.txt` and `grep -cE '^Fuzz' go-test-list.txt`. This compiles every test binary and runs nothing. |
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
