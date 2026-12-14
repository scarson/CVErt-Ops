# Test audit: API-U1, corpus tests on the corpus template and the cves_test.go golden tests in parallel — plan

**Goal:** Take the remaining `internal/api` corpus and NVD golden tests out of the serial phase, and move the corpus tests that can use a private clone of the prepared corpus from a direct seed (`testutil.SeedCorpus`, about 14 s each) to a clone of the binary's corpus template (`testutil.NewCorpusDB`, about 0.1 s after the first caller). Every test keeps its name and its assertions.

**Architecture:** Test-only, in `internal/api`. Phase 1: four `cves_test.go` tests call `t.Parallel()`. Phase 2: `TestCVEs_KEVFieldsOnSeededCorpus` uses `NewCorpusDB`. Phase 3: `TestCheckIntegration_GoldenCorpusNoCursors` gains an assertion that the corpus was consulted (authorized by the orchestrator). Phase 4: `newSecurityFixture` gains a database parameter through a wrapper (the orchestrator relayed by about 09:17 UTC that the agent-access session allows this change within stated limits), and the two check-integration golden tests use `NewCorpusDB`. `TestGetCVEFixStatus_SeededCorpus` stays on `SeedCorpus`.

**Tech Stack:** Go 1.27 `testing`, `testutil.NewCorpusDB` (PR #377, `36bd16ed`), the campaign runner `test-targeted`.

**Source:** findings API-1 and API-3 in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md`; assigned by the orchestrator on 2026-12-14 (messages of 08:57 and 09:13 UTC) after PR #369 released `cves_test.go` and PR #377 added `NewCorpusDB`. Adoption rules: `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 5, "Adopting `NewCorpusDB`" (first caller's cost; clock-written columns).

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.



## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, `gpt-6.3-astra`, cross-model, turn 13): "ready to execute after the minor wording clarifications, no further round needed"; applied. Phase 3 was added after the review on the orchestrator's instruction and goes to the PR review
**Overall:** Phases 1-4 committed (`eabb2ae4`, `ec7091db`, `fff728dd`, `4627be86`); Phase 5: PR #397 (https://github.com/scarson/CVErt-Ops/pull/397) open, Astra PR review (turn 14) done and applied, CI pending.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — `cves_test.go` golden and corpus tests in parallel | ✅ Committed | `eabb2ae4` | 8 pauses after; SAME |
| 2 — KEV corpus test on `NewCorpusDB` | ✅ Committed | `ec7091db` | SAME; race ×3; break red |
| 3 — No-cursors test shows the corpus was consulted | ✅ Committed | `fff728dd` | empty-DB break PASS before, FAIL after |
| 4 — Check-integration golden tests on `NewCorpusDB` | ✅ Committed | `4627be86` | 28 names SAME; race ×3; two breaks red; hunks at lines 45-55 only |
| 5 — Lint, PR | 🚧 In progress | — | lint 0 issues; PR #397 (https://github.com/scarson/CVErt-Ops/pull/397) |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- PR review (turn 14): test code confirmed; the PR's timing explanation was too broad (the control's 0.14 → 5.54 s is the shared PostgreSQL start moving into the parallel phase), the loop rows are now listed explicitly, and this plan's wording and PR link are corrected.
- Round 1 (turn 12): before Phase 3, the no-cursors test's empty-database break was expected to pass (it did), so it got a second break (an NVD cursor on the clone); breaks are undone with the Edit tool, not `git checkout`; a database-only control (`TestRoleRecompute_SingleGroup`); a self-contained selection for the check-integration conversion (24 callers, now Phase 4); before-runs on the committed preceding tree instead of short-path worktrees; the golden-corpus test calls `newSecurityFixtureOn` and `setCheckCursors` inline; the seed-work statement in the PR.

### Discoveries
- The Phase 4 selection's before and after runs each skip `TestCheckIntegration_TargetedPatches/Mixed_snapshot`, a skip in the test itself and unchanged by this plan.
- Coverage gap, fixed in Phase 3 with the orchestrator's authorization (2026-12-14): `TestCheckIntegration_GoldenCorpusNoCursors` asserts only incomplete-data flags (`check_integration_test.go:492-501`), so before Phase 3 it passed on an empty database and could not tell a fixed advisory on incomplete data from none.

## Context the executor needs

- **What `NewCorpusDB` does** (`internal/testutil/corpus.go:38-48`): returns a `*TestDB` on a new database cloned from a template that the first caller in the test binary seeds with the golden corpus (about 14 s, once; concurrent first callers wait for it). A clone takes 0.07-0.14 s. In a clone, clock-written columns (`date_modified_canonical`, `date_first_seen`, `date_match_inputs_changed`, `date_epss_updated`, every `ingested_at`, `cve_fix_first_seen.first_seen_at`) hold the template's preparation time, not this test's. A converted test must not depend on any of them being from its own run.
- **The `internal/api` corpus and golden callers** (at `origin/dev` after `36bd16ed`; recheck line numbers):
  - `cves_test.go`: `TestGetCVE_ReturnsCPEMatchRanges` (`:1062`), `TestGetCVE_CPEMatchesSkipNotVulnerablePlatform` (`:1100`), `TestGetCVE_ReturnsCNAAffectedBeforeNVDAnalysis` (`:1125`): each ingests `GoldenPatch(t, "nvd", ...)` into its own `NewTestDB`; not corpus tests, they only become parallel. `TestCVEs_KEVFieldsOnSeededCorpus` (`:1562`): seeds the corpus, has the comment "// Not parallel: SeedCorpus sets an environment variable." (`:1563`). Its assertions read KEV fixture dates (`kev_date_added` 2021-12-10, `kev_due_date` 2021-12-24), filters and cursor pages, none a clock-written column relative to the test's run (verify in Step 2.0).
  - `cves_fix_status_test.go`: `TestGetCVEFixStatus_SeededCorpus` asserts `fixed_at` from `cve_fix_first_seen` against its own `start` (`:54,97-100`; `start` is taken after the seed and server setup, so the bound is approximate already). **Stays on `SeedCorpus`; do not reword its bound** (orchestrator, 09:13 UTC). So the binary still runs one direct seed beside the template's; the PR says so.
  - `check_integration_test.go`: `TestCheckIntegration_GoldenCorpus` (`newCompleteCheckFixture` → `newSecurityFixture`) and `TestCheckIntegration_GoldenCorpusNoCursors` (`newSecurityFixture`). The database is built inside `newSecurityFixture` (`openapi_security_test.go:45-106`), a file the agent-access session's agent-guide slice (branch `docs/agent-guide`) also edits, at `declaredOperation`/`declaredOperations` (about lines 168-197) and with a new test after `TestOpenAPISecurity_TableCoversEveryOperation` (about line 304). It allows this plan to change only `newSecurityFixture` and add `newSecurityFixtureOn` beside it, touching nothing from line 160 down; whichever PR lands second merges `dev`. The NoCursors test depends on no feed cursors: a clone has none, the same as a direct seed.
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `cves_test.go`, `check_integration_test.go`, `openapi_security_test.go` before starting. Claimed by the agent-access session, not touched by this plan: `openapi_spec.go`, `openapi.json`, `internal/ai/sanitize.go`, `key_scope_inventory_test.go`, the new `agent_guide_test.go` and `openapi_errors_test.go` (PR #386). PR #382 merged at `c27cdd4e`, releasing `whoami.go` and `whoami_test.go`; recheck the live holds.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs"; `codex-collab` takes Codex slots itself; log entry names from `date -u`; CI must pass every job before the ready line (`CAMPAIGN.md` section 10).

## Phase 1 — `cves_test.go` golden and corpus tests in parallel

**Execution Status:** ✅ COMMITTED at `eabb2ae4` on 2026-12-14; ships with the Phase 5 PR

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

Names file `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u1-names.txt`: the four `cves_test.go` tests, the database-only control `TestRoleRecompute_SingleGroup` (`scim_roles_test.go`: `NewTestDB`, store calls, no registration, corpus or HTTP; already parallel), and the other three corpus tests, `TestCheckIntegration_GoldenCorpus`, `TestCheckIntegration_GoldenCorpusNoCursors` and `TestGetCVEFixStatus_SeededCorpus` (already parallel), so the same names give the whole PR's before and after. Eight names.

- [x] **Step 1:** Before-run on the branch base, before any edit (label `api-u1-before`): PASS; among the four `cves_test.go` names, no top-level `pause` (four in total: the control and the three other corpus tests). This run is also the PR's combined "before" (Phase 4 Step 4).
- [x] **Step 2:** Check that none of the four calls `t.Setenv`, `t.Chdir` or `CaptureDefaultLog`, or writes a package variable or registry (`grep -nE 'Setenv|Chdir|CaptureDefaultLog|SetDefault|Register' internal/api/cves_test.go`, read each hit's enclosing test). Add `t.Parallel()` as the first statement of each. Remove only the comment line at `cves_test.go:1563`.
- [x] **Step 3:** After-run (label `api-u1-p1-after`): PASS, `diff-cases` against `api-u1-before`: SAME; eight top-level `pause` events.
- [x] **Step 4:** Commit with a log entry.

## Phase 2 — KEV corpus test on `NewCorpusDB`

**Execution Status:** ✅ COMMITTED at `ec7091db` on 2026-12-14; ships with the Phase 5 PR

- [x] **Step 0:** Read `TestCVEs_KEVFieldsOnSeededCorpus` in full (`cves_test.go:1562-1746` at the branch base) and list every value it asserts. Confirm none is a clock-written column (see Context) or is compared with the current time (its cursor-pages subtest sorts the collected IDs before comparing; it does not depend on modification dates falling in its run); record the list in the log entry. If one is, stop and report to the orchestrator.
- [x] **Step 1: before** on the committed Phase 1 tree, before editing (label `api-u1-p2-before`, names file as Phase 1).
- [x] **Step 2:** Replace `db := testutil.NewTestDB(t)` and `testutil.SeedCorpus(t, db)` with `db := testutil.NewCorpusDB(t)`. Update its doc comment only if it names `SeedCorpus` or seeding.
- [x] **Step 3: after** (label `api-u1-p2-after`), minutes after Step 1, same names: PASS, `diff-cases` SAME. This is the **first-caller comparison**: the KEV test is the binary's only `NewCorpusDB` caller here, so it pays the template's preparation (about 14 s) plus its clone; report its elapsed, the control's, the three NVD tests' and package elapsed for both runs. Do not sum parallel tests' elapsed as wall-clock savings.
- [x] **Step 4:** `--count 3 --race` on the eight names (label `api-u1-p2-race3`): three passes each, no `DATA RACE`; report every iteration (iteration 1 prepares the template, later iterations clone it).
- [x] **Step 5: break** (label `api-u1-break-kev-empty`): replace `testutil.NewCorpusDB(t)` with `testutil.NewTestDB(t)` in the KEV test → it fails (list entries, detail requests and the ransomware set are missing). Record the failure lines. **Undo only that edit with the Edit tool** (not `git checkout`, which would discard Step 2), and confirm with `git diff` that the intended change alone remains.
- [x] **Step 6:** Commit with a log entry.

## Phase 3 — The no-cursors test shows the corpus was consulted

**Execution Status:** ✅ COMMITTED at `fff728dd` on 2026-12-14; ships with the Phase 5 PR

Authorized by the orchestrator (2026-12-14, after PR #383): an assertion change, its own commit. `TestCheckIntegration_GoldenCorpusNoCursors` asserts only incomplete-data flags (`check_integration_test.go:492-501`), so it passes on an empty database. On incomplete data the evaluator still counts the advisories it evaluated before setting `cannot_evaluate`/`data_incomplete` (`internal/check/evaluate.go`, `setStatus`, counts set before the status), and the corpus's Node advisories are not-affected for 24.22.1 (the complete-data subtest asserts `res.Counts.NotAffected != 0`, `check_integration_test.go:263-271`).

- [x] **Step 1: break before** (label `api-u1-break-nocursors-empty-before`): replace `testutil.SeedCorpus(t, f.db)` in the test with nothing (empty database). Expected PASS: record the log as the evidence that the test passed on an empty database. Undo with the Edit tool; `git diff` clean for the file.
- [x] **Step 2:** In the subtest, after the existing checks, add: `if res.Counts.NotAffected == 0 { t.Errorf("counts %+v, want the corpus's Node advisories counted as not affected", res.Counts) }`. No other change.
- [x] **Step 3:** Run the test (label `api-u1-p3-nocursors`): PASS.
- [x] **Step 4: break after** (label `api-u1-break-nocursors-empty-after`): the same empty-database edit → FAIL on the new assertion. Record the failure line. Undo with the Edit tool; `git diff` shows only Step 2.
- [x] **Step 5:** Commit (`test(api): the no-cursors check test shows the corpus was consulted`, subject says "strengthen") with a log entry.

## Phase 4 — Check-integration golden tests on `NewCorpusDB`

**Execution Status:** ✅ COMMITTED at `4627be86` on 2026-12-14; ships with the Phase 5 PR

This is the PR's last code commit. In `openapi_security_test.go` change only `newSecurityFixture` (`:45-106` at the branch base) and add `newSecurityFixtureOn` next to it; touch nothing from line 160 down (the agent-access session's limit, relayed by the orchestrator on 2026-12-14; its PR #386 edits this file at hunks starting near lines 166, 185 and 291). Before the commit, `git diff -U0 -- internal/api/openapi_security_test.go` must show hunks only above line 160. If #386 lands first, merge `origin/dev` before the PR.

- [x] **Step 0: selection**, on the committed Phase 3 tree, before editing; freeze it for both runs (after the change the two golden tests no longer reach the original helpers). From the worktree root in PowerShell:

```powershell
$hits = git grep -h -E '^func |(newSecurityFixture|newCompleteCheckFixture)\(' HEAD -- 'internal/api/*_test.go' |
    ForEach-Object {
        if ($_ -match '^func ') {
            $name = if ($_ -match '^func (Test\w+)\(') { $Matches[1] }
        } elseif ($name) {
            $name
        }
    } | Sort-Object -Unique
$hits.Count
($hits + 'TestGetCVE_ReturnsCPEMatchRanges', 'TestGetCVE_CPEMatchesSkipNotVulnerablePlatform', 'TestGetCVE_ReturnsCNAAffectedBeforeNVDAnalysis', 'TestRoleRecompute_SingleGroup') | Sort-Object -Unique |
    Set-Content -Encoding utf8 C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u1-p4-names.txt
```

  Expected: 24 fixture callers (Astra turn 12 counted them at `origin/dev` `4f8c1886`: `check_test.go` 10, `org_suspension_test.go` 5, `check_integration_test.go` 3, `key_scope_integration_test.go` 2, one each in `cves_test.go`, `log_middleware_test.go`, `openapi_security_test.go`, `watchlists_item_upkeep_test.go`), 28 names with the controls. Before-run (label `api-u1-p4-before`): PASS.
- [x] **Step 1:** In `openapi_security_test.go`, rename the body of `newSecurityFixture(t)` to `newSecurityFixtureOn(t *testing.T, db *testutil.TestDB) *securityFixture`, which uses `db` instead of creating one; `newSecurityFixture(t)` becomes `t.Helper(); return newSecurityFixtureOn(t, testutil.NewTestDB(t))`. `t.Helper()` and a doc comment in both. Every other caller is unchanged.
- [x] **Step 2:** `TestCheckIntegration_GoldenCorpus`: replace `f := newCompleteCheckFixture(t)` and `testutil.SeedCorpus(t, f.db)` with `f := newSecurityFixtureOn(t, testutil.NewCorpusDB(t))` then `setCheckCursors(t, f, "ghsa", "osv", "nvd")` (what `newCompleteCheckFixture` does, `check_integration_test.go:53-57`, which stays for its other callers). `TestCheckIntegration_GoldenCorpusNoCursors`: replace `newSecurityFixture(t)` and `SeedCorpus` with `newSecurityFixtureOn(t, testutil.NewCorpusDB(t))`. The golden-corpus test writes KEV and EPSS data and feed timestamps into its clone; a clone is private to the test (`internal/testutil/corpus.go:44-56`, privacy test `corpus_test.go:303-379`). Update the file's ABOUTME (`check_integration_test.go:2`) if it names `SeedCorpus`.
- [x] **Step 3: after** (label `api-u1-p4-after`) with the frozen names, within minutes of the before-run and before the race run: PASS, `diff-cases` SAME. Report whole-test and package elapsed for both runs: here two callers share one template preparation (`sync.Once`, `corpus.go:63-70`). `--count 3 --race` on the two golden tests (label `api-u1-p4-race3`), every iteration reported.
- [x] **Step 4: combined timing**: run `api-u1-names.txt` on the final tree (label `api-u1-combined-after`) and compare it with `api-u1-before` (the branch base, same eight names): `diff-cases` SAME; report each corpus test's elapsed and package elapsed. This is the end-to-end comparison, against four direct seeds at the base; report the time between the two runs and the control's elapsed on both sides. The adjacent phase pairs carry the attribution.
- [x] **Step 5: breaks**, each undone with the Edit tool only (not `git checkout`), then `git diff` checked:
  - `api-u1-break-check-empty`: swap `testutil.NewCorpusDB(t)` for `testutil.NewTestDB(t)` in both golden tests. Expected: both FAIL, `TestCheckIntegration_GoldenCorpus` on its corpus data (Node ranges, distro records, Drupal package) and `TestCheckIntegration_GoldenCorpusNoCursors` on the Phase 3 assertion.
  - `api-u1-break-nocursors-nvd`: keep the clone in the no-cursors test and add `setCheckCursors(t, f, "nvd")` after the fixture → it FAILS (the same Node version answers complete and not affected, as in `check_integration_test.go:263-271`).
- [x] **Step 6:** Commit (the PR's last code commit) with a log entry.

## Phase 5 — Lint, PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T09:45Z (branch `claude/test-audit-api-u1-corpus-template`); lint clean, PR #397 open, Astra PR review (turn 14) applied, CI pending

- [x] **Step 1:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [ ] **Step 2:** Plan banners commit with its own log entry; push; PR to `dev` titled `test(api): corpus tests on the corpus template; cves golden tests in parallel`. Body: per phase what changed and why it is safe; the timing pairs with controls (first-caller comparison, shared-template comparison, combined); the case sets; the race runs with every iteration; each break with its failure lines, including that before Phase 3 the no-cursors test passed on an empty database (log `api-u1-break-nocursors-empty-before`) and fails on one after it; runner status lines and log paths; loop rows outside named subtests in the changed tests; and the seed work: "A single-count API run containing all four corpus tests performs two full corpus seeds, down from four. Three tests use private clones of one shared corpus template. `TestGetCVEFixStatus_SeededCorpus` keeps its direct seed to preserve the relationship between `fixed_at` and its own run" (a `--count 3` run including it repeats its direct seed each iteration; the template is prepared once per binary); Astra review. Wait for CI with `gh pr checks <n> --watch` in the background; ready line to the orchestrator with the head SHA and CI result. 

Do NOT: change any assertion other than the Phase 3 addition the orchestrator authorized; change `internal/testutil`; move `TestGetCVEFixStatus_SeededCorpus`; touch the claimed files.
