# Feed tests: handlers that do not call FailNow, rate-limiter waits and the NVD key covered: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, unit U-feed-2: SD-58 and the `generic/index_test.go` part of SD-60 of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md`, plus two follow-ups the orchestrator asked for in its review of PR #375 (recorded in the shared notes folder as `store-data-ufeed2-followups.md`).

**Goal:** In `internal/feed/generic`, make the ten assertion calls that SD-58 names consistent and safe: handlers report with `t.Errorf` and `http.Error` instead of calling `t.Fatalf` off the test goroutine, and setup checks use `require`. Run the 12 parser tests of `generic/index_test.go` in parallel. Add a test per rate-limiter call site in `redhat`, `msrc` and `ghsa` that fails if `Fetch` stops calling `rateLimiter.Wait`. Make the EPSS golden test fail if the NVD `apiKey` header reaches its fixture server. No production code changes.

**Architecture:** `t.Fatalf` must run on the goroutine of the test (testing package docs); from an `httptest` handler it ends only the handler goroutine, so the client sees a dropped connection and the failure can be reported at the wrong place. `x/time/rate` v0.16.0 refuses a `Wait` at once in two cases this plan uses: `rate.NewLimiter(0, 0)` (`n > burst`, `rate.go:259-261`), and the second `Wait` on `rate.NewLimiter(0, 1)` when the context has a deadline (the needed delay is infinite, larger than the deadline, `rate.go:268-277,405-408`). Without a deadline that second `Wait` would block forever, so those tests use `context.WithTimeout`.

**Tech Stack:** Go 1.27, `golang.org/x/time/rate` v0.16.0, `net/http/httptest`, `testify` where the file already uses it.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 12, STATUS OK); corrections applied: a transport unit test for `withoutNVDAPIKey`, committing before the Phase 4 break tests, the second-request fixture conditions, named after runs, and the loop rows. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 4/5 phases shipped; phase 5 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before runs | ✅ Shipped | — (runs only) | `*store-data-ufeed2-before-*` (generic 145 cases with 1 skip already there, redhat 43, msrc 18, ghsa 66, epss 1) |
| 2 — `generic` assertions and parallel parser tests | ✅ Shipped | `04222624` | 2026-12-14 |
| 3 — Rate-limiter wait tests | ✅ Shipped | `57a0430d`, `a62f6127` | 2026-12-14; `a62f6127` from the PR review |
| 4 — NVD key on the wire | ✅ Shipped | `7f410688` | 2026-12-14 |
| 5 — Verification and PR | 🚧 In progress | — | PR #407 (https://github.com/scarson/CVErt-Ops/pull/407), branch `claude/feed-generic-asserts-limiter-wait`; Astra PR review turn 13 applied |

### Deviations
- Phase 3: the two detail tests use two entries and `rate.NewLimiter(0, 2)` and expect 2 requests, instead of one entry, burst 1 and 1 request, so a single wait for all detail requests also fails them (Astra PR review; `a62f6127`).
- Phase 1: the before runs of `generic`, `redhat`, `msrc` and `ghsa` used `--whole-package`, which CAMPAIGN.md allows only when the orchestrator asks (plan review). The packages have no database and take about a second each; the after runs name every test instead, and the PR body says so.

### Discoveries
- The first Phase 4 wrapper-removal mutation did not compile (unbalanced brace); the second form ran and failed as expected. Recorded in the log entry.

## Rules for every task

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` (this project keeps it under `dev/`), sections 9 and 16.

New tests (Phases 3 and 4) are written to pass against the current code and are shown able to fail by a break test in production code, restored with `git checkout -- <file>`. Changed assertions (Phase 2) keep their meaning; no break test is needed for a call that only moves from `t.Fatalf` to `t.Errorf` plus `http.Error`, because the test still fails on the same condition.

Runs go through `test-targeted go --cwd <worktree> --pkg <pkg> (--run <name> | --run-file <file> | --whole-package) --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`. `generic`, `redhat`, `msrc` and `ghsa` have no database tests; `epss` does. Name tests, except where Phase 1 says otherwise.

Do NOT delete, skip or weaken a test, and do NOT change a fixture under `testdata`.

## Phase 1 — Before runs

**Execution Status:** ✅ SHIPPED (runs only, no commit) on 2026-12-14

`--whole-package` before any change for `./internal/feed/generic`, `./internal/feed/redhat`, `./internal/feed/msrc`, `./internal/feed/ghsa` (labels `store-data-ufeed2-before-<pkg>`); these packages have no database and run in about a second each, so the whole package is the cheapest exact case set. For `./internal/feed/epss`, name `TestApply_GoldenFiles` only (label `store-data-ufeed2-before-epss`).

## Phase 2 — `generic` assertions and parallel parser tests

**Execution Status:** ✅ SHIPPED at `04222624` on 2026-12-14

### Task 2.1 — Handlers do not call `t.Fatalf` (SD-58)

`internal/feed/generic/adapter_test.go`: the five `t.Fatalf` calls inside `httptest` handlers (at the plan's commit lines 504, 613, 660, 1109, 1184; find them with `grep -n 't.Fatalf' internal/feed/generic/adapter_test.go` and confirm each is inside a `http.HandlerFunc`). Replace each with `t.Errorf(<same format and arguments>)`, then `http.Error(w, "<same text without arguments>", http.StatusInternalServerError)`, then `return`. Keep the test's own assertions after `Fetch` unchanged; the test still fails through `t.Errorf`.

### Task 2.2 — `require` for setup checks (SD-58)

- `internal/feed/generic/config_test.go`: the four `if err := os.WriteFile(...); err != nil { t.Fatal(err) }` blocks (plan's commit lines 307, 316, 321, 359) become `require.NoError(t, os.WriteFile(...))`. Add the `require` import if the file lacks it.
- `internal/feed/generic/csaf_walk_test.go:142`: `t.Fatal("run did not reach its last page")` becomes `require.FailNow(t, "run did not reach its last page")`.

### Task 2.3 — Parser tests in parallel (SD-60, `generic/index_test.go` part)

`t.Parallel()` as the first statement of each of the 12 top-level tests in `internal/feed/generic/index_test.go`. At the plan's commit the file has no `t.Setenv`, `slog.SetDefault`, `CaptureDefaultLog` or package variables; confirm with `grep -n 'Setenv\|SetDefault\|CaptureDefaultLog\|^var ' internal/feed/generic/index_test.go` and stop if anything appears. Subtests keep their current form.

## Phase 3 — Rate-limiter wait tests

**Execution Status:** ✅ SHIPPED at `57a0430d` and `a62f6127` on 2026-12-14

The pin tests from PR #375 check the limiter's interval and burst, but no test fails if `Fetch` stops calling `rateLimiter.Wait`. Add one in-package test per call site. Each uses the file's existing fixture-server pattern (for example the server and client set-up of `TestFetch_Success` in the same file), counts the requests the server receives with an `atomic.Int32`, builds the adapter with `New(client)`, and replaces `a.rateLimiter` with a refusing limiter.

| Package | Test | Limiter and context | Call site | Expect |
|---|---|---|---|---|
| `redhat` | `TestFetch_RateLimitRefusedBeforeListRequest` | `rate.NewLimiter(0, 0)`, `context.Background()` | list page, `adapter.go:399` | `Fetch` returns an error containing `"redhat: rate limit"`; 0 requests |
| `redhat` | `TestFetch_RateLimitRefusedBeforeDetailRequest` | `rate.NewLimiter(0, 1)`, `context.WithTimeout(.., 30*time.Second)` | detail, `adapter.go:453` | the list response names at least one CVE; error containing `"redhat: rate limit"`; exactly 1 request (the list) |
| `msrc` | `TestFetch_RateLimitRefusedBeforeChangesRequest` | `rate.NewLimiter(0, 0)` | `changes.csv`, `adapter.go:314` | error containing `"msrc: rate limit"`; 0 requests |
| `msrc` | `TestFetch_RateLimitRefusedBeforeDocumentRequest` | `rate.NewLimiter(0, 1)`, context with a 30 s timeout | CSAF document, `adapter.go:378` | `changes.csv` lists at least one document; error containing `"msrc: rate limit"`; exactly 1 request |
| `ghsa` | `TestFetch_RateLimitRefusedBeforeRequest` | `rate.NewLimiter(0, 0)` | page, `adapter.go:118` | error containing `"ghsa: rate limit"`; 0 requests |

For the two second-request tests, the first response must lead to a second `Wait`: the Red Hat list must name a CVE with a non-empty `CVE` field, and the MSRC `changes.csv` must list a document newer than the zero cursor (plan review; `redhat/adapter.go:441-454`, `msrc/adapter.go:341-353`). Each test calls `t.Parallel()` (these packages have no process-wide state in these tests). Handlers report unexpected requests with `t.Errorf` and `http.Error`, never `t.Fatalf` (Task 2.1).

Break tests, each restored with `git checkout -- internal/feed/<pkg>/adapter.go`: delete the `Wait` call and its error check at each of the five call sites, one at a time, and run that site's test. Expected: the test fails (a request is made, or `Fetch` succeeds or fails with another error).

## Phase 4 — NVD key on the wire

**Execution Status:** ✅ SHIPPED at `7f410688` on 2026-12-14

`internal/feed/epss/golden_test.go`, `seedNVDForEPSS`: the fixture handler, before it serves a response, checks `len(r.Header.Values("apiKey")) != 0` (an empty header counts too); when it is true it calls `t.Errorf("fixture request carried an NVD apiKey header")` and `http.Error(w, "apiKey header sent", http.StatusBadRequest)` and returns. With `withoutNVDAPIKey` in place the header never arrives, so the test passes with or without `NVD_API_KEY` set.

The testutil fixture client that also strips the header (`internal/testutil/fixturetransport.go`, `newFixtureClient`) is unexported at the plan's commit, so `withoutNVDAPIKey` stays. If an exported fixture client exists when this phase runs, use it and delete the local type instead (orchestrator's instruction), and record that under Deviations.

The header check only sees a key when `NVD_API_KEY` is set, so it is not a regression test in an ordinary run (plan review). Add `TestWithoutNVDAPIKey_DropsTheHeader` to the same file (no database, `t.Parallel()`): an `httptest` server records the `apiKey` values it receives; a request carrying `apiKey: synthetic-key` goes through `withoutNVDAPIKey{inner: http.DefaultTransport}`; assert the server saw no `apiKey` header, and that the caller's request still carries its header (the wrapper works on a clone). The pattern follows `internal/testutil/fixturetransport_test.go:18-49`.

Commit the passing Phase 4 change before the break tests, so `git checkout` restores the committed test and not the file before the change (plan review).

Break tests, each restored with `git checkout -- internal/feed/epss/golden_test.go`:
- Make `withoutNVDAPIKey.RoundTrip` pass the request through without deleting the header. Expected: `TestWithoutNVDAPIKey_DropsTheHeader` fails.
- Replace the client's transport `withoutNVDAPIKey{inner: X}` with `X` and run `TestApply_GoldenFiles` with `--env NVD_API_KEY=would-leak-if-sent`. Expected: the test fails with "fixture request carried an NVD apiKey header". After restoring, run it again without the variable and with it: both pass.

## Phase 5 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 10:10Z (branch `claude/feed-generic-asserts-limiter-wait`; steps 1-4 done)

1. After runs with the same labels' `after` form, naming every top-level test of each package (`--run-file` built from the before log's case list plus the new tests), not `--whole-package` (see Deviations); `diff-cases` per package. Expected: `generic` SAME; `redhat` +2, `msrc` +2, `ghsa` +1, `epss` +1 (`TestWithoutNVDAPIKey_DropsTheHeader`; the epss runs name `TestApply_GoldenFiles` and it), nothing removed or changed. Loop rows without `t.Run` in changed tests: the CSV, ROLIE and RSS limit loops in `generic/index_test.go:192-207` are unchanged; state them in the PR body.
2. `--race --count 3` once for `generic`, `redhat`, `msrc` and `ghsa` (whole package, no database) and for `TestApply_GoldenFiles`.
3. The break tests of Phases 3 and 4, quoted in the PR body.
4. `golangci-lint run --allow-parallel-runners ./internal/feed/generic/... ./internal/feed/redhat/... ./internal/feed/msrc/... ./internal/feed/ghsa/... ./internal/feed/epss/...` clean.
5. Implementation-log entry; Astra review of the diff (at most three rounds).
6. PR to `dev`, title `test(feed): handler assertions on the test goroutine; tests for the rate-limiter waits and the NVD key`. Body: case diffs, break tests, race, lint, review, CI shards (every changed test is in `Test: Other`). Wait for CI with `gh pr checks <n> --watch` in the background; send the orchestrator the ready line with the CI result.
