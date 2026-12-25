# reroute: a private transport per To Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** `reroute.To` forwards through its own clone of `http.DefaultTransport`, so no other test's `httptest.Server.Close` can fail its round trips with "http: CloseIdleConnections called".

**Architecture:** One line in `To`: `next` becomes `http.DefaultTransport.(*http.Transport).Clone()` instead of `http.DefaultTransport`. A package comment gives the reason, with Go source lines. One regression test opens the race window deterministically with an `httptrace` hook. `To`'s signature and documented behaviour do not change.

**Tech Stack:** Go 1.27.5, standard library only (`net/http`, `net/http/httptrace`).

**Context:**
- **The failure.** `TestTo_LeavesTheCallersRequestUnchanged` failed once in CI under `-race` (run 49323739890, job 151773770567, on PR #458): `net/http: HTTP/1.x transport connection broken: http: CloseIdleConnections called`.
- **The cause** (Go 1.27.5 source; `readLoop`, `roundTrip`, `CloseIdleConnections` and `tryPutIdleConn` are identical in WSL's Go 1.27.4):
  - `httptest.Server.Close` calls `http.DefaultTransport.CloseIdleConnections()` (`net/http/httptest/server.go:515`).
  - For a response with no body, `(*persistConn).readLoop` puts the connection in the idle pool (`net/http/transport.go:2561`) before the unbuffered send of the response to `roundTrip` (`transport.go:2568`).
  - A close in that gap can make `roundTrip` see the closed connection before the response. It then returns the error above. In the targeted reproduction this happened in about 4 % of round trips (128 of 3,000).
  - Every `reroute.To` transport shared `http.DefaultTransport`, so any parallel test's server close could hit any other test's bodyless round trip. `reroute`'s own target server answers 200 with no body.
- **Assigned by** the orchestrator at 20:27Z on 2026-12-14, on five conditions (handoff `docs/handoffs/2026-12-14-test-audit-infra-handoff-2.md`, "Update, 20:27Z"). The `httptrace` reproduction design came from the orchestrator at 20:32Z.
- **Out of scope:** `testutil.NewFixtureClient`, `testutil.NewURLRewriteTransport` and `http.DefaultClient` callers have the same exposure. They are counted under "Wider exposure" below. Whether they change is the orchestrator's decision.

---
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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 43), verdict mergeable. No blocker. All 3 should-fix findings were applied: the exposure table, the MCP path, and a loopback original URL plus a bodyless check in the regression test. Both nits were applied: idle connections, "can make", and collection after body close.
**Overall:** 1/1 phases shipped; PR #470 merged as `5d520ac8`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Private transport, regression test, evidence | ✅ Shipped | `f5ca3676` | PR #470 https://github.com/scarson/CVErt-Ops/pull/470 merged at `5d520ac8` |

### Deviations
- Task 1.1: the regression test and the fix were written and run (red, then green, on Linux) before the plan was written and reviewed. The plan records that work. Astra reviews the plan and the diff together.

### Discoveries
- WSL's `~/.local/share/mise/installs/go/1.27` links to 1.27.4. No 1.27.5 is installed there, despite handoff 2's step 1. The functions in the race are identical between the two versions; only the TLS and proxy code differs.

## Phase 1 — Private transport, regression test, evidence

**Execution Status:** ✅ SHIPPED at `f5ca3676` on 2026-12-14
(PR #470 merged at `5d520ac8`)

### Task 1.1: The regression test, then the fix

**Files:**
- Modify: `internal/testutil/reroute/reroute.go` (package comment; `To`'s `next`)
- Test: `internal/testutil/reroute/reroute_test.go` (`TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport`)

**The test.**
- A target server that answers `WriteHeader(200)` with no body, so the connection is pooled before `RoundTrip` returns.
- An `httptrace.ClientTrace` whose `PutIdleConn(nil)` calls `http.DefaultTransport.(*http.Transport).CloseIdleConnections()`, as `httptest.Server.Close` does. Go calls `PutIdleConn(nil)` right after `tryPutIdleConn` succeeds (`transport.go:2469-2481`), on the read-loop goroutine, inside the gap.
- 500 round trips through `reroute.To`. Any error fails the test.
- It also fails if the hook never saw a pooled connection, so a change that stops pooling cannot pass it vacuously.
- It is not parallel: it closes the shared pool, which would hit a parallel sibling that still used it.

**Red:** on Linux under `-race`, 20 of 20 runs failed. The first version failed within its first 79 round trips, the revised version within 132.
**Green:** the fix. `To`'s other behaviour (one target, path, query, headers and `Host` kept, on a copy) does not change, and the existing tests cover it.

BEFORE marking this task complete: if any assertion races or flakes, fix the synchronization; never weaken or remove the assertion.

### Task 1.2: Evidence

1. **Targeted reproduction** (uncommitted `zz_repro_test.go`, 3,000 bodyless round trips with the hook): before and after, with a body and a private clone as controls.
2. **Natural rate:** `go test -race -count=N -run 'TestTo_…'` on Linux, before and after, the same five tests.
3. **Break:** restoring `next: http.DefaultTransport` is the "before" state. The regression test fails on it.
4. **Connections and goroutines:** count `persistConn.readLoop` and `writeLoop` goroutines with 20 clones holding idle connections, then after their servers close.
5. **Case sets SAME** for the nine converted packages, through `test-targeted go` and `diff-cases`, with the old and new `reroute.go`.
6. **Lint** with `--allow-parallel-runners`.

**Results** (Linux, WSL Ubuntu-24.04, Go 1.27.4, `-race`, unless a row says otherwise. The step script did not record its `go test` arguments in these logs; the counts and flags are from the commands run, and later runs record them. Logs in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/wsl-reroute/`; the host did not sleep between 20:33 and 20:49Z):

| Check | Before | After |
|---|---|---|
| Targeted, bodyless, through `To` | 128 of 3,000 failed | 0 of 3,000 |
| Targeted controls (with a body; a private clone) | 0 and 0 | 0 and 0 |
| Regression test (the revised version) | failed 20 of 20 runs | passed 200 of 200 runs |
| Natural, the five original `TestTo_` tests | 2 of 5,000 runs, then 2 of 20,000, all with the CI error | 0 of 20,000 runs |
| Connection goroutines, 20 clones | — | 40 while idle, 0 three ms after the servers closed |
| Case sets, nine converted packages, 66 cases (Windows, `test-targeted`, without `-race`) | — | SAME in each (`runs/infra/reroute-cases-summary.txt`) |
| Whole package on Windows under `-race`; 50 runs on Linux | — | pass |
| Lint (`golangci-lint` 2.15.0, Windows) | — | 0 issues (`runs/infra/reroute-lint-after.txt`) |

The natural rate is too low to prove the fix by itself: 4 in 25,000 before, 0 in 20,000 after. The targeted reproduction and the regression test are the evidence.

## Connections and goroutines of each clone

- Each `To` call makes one `*http.Transport`. Its connections all go to the one target server: the transport rewrites every request's scheme and host to it.
- `httptest.Server.Close` closes every idle and new server-side connection (`server.go:482-503`, `StateIdle` and `StateNew`). It waits for active requests, with keep-alives disabled, so their connections close when they finish. Each client connection's `readLoop` then reads EOF, and its read and write goroutines exit.
- Measured on Linux: 20 clones with idle connections held 40 such goroutines. 3 ms after the 20 servers closed, there were 0.
- If a server is never closed, the clone's idle connections end at `IdleConnTimeout`, 90 s, copied from `http.DefaultTransport` (`transport.go:55`).
- The `*http.Transport` has no goroutine of its own. A live connection keeps a reference to its transport (`transport.go:2246-2252`), and an unread response body keeps `readLoop` waiting for the caller (`:2618-2649`). The transport becomes collectible once the caller and its connections release it. That normally follows response-body cleanup, and then the server closing the connection or the client closing it at the idle timeout (`transport.go:1227-1231`, `:2356`). The measurement above shows the goroutines exit; it does not measure collection.
- Leak checks in the repository: `internal/secure/writer_test.go:310-324` counts goroutines, and `internal/api/readyz.go` reads the count. Neither package imports `reroute`.
- `To` does not need to return something closable, so its signature stays.

## Wider exposure (condition 5, for the orchestrator)

**Probe.** The same hook through each helper, against a bodyless server, 3,000 round trips, on Windows:
- `NewFixtureClient`: 377 failed;
- `NewURLRewriteTransport` over `http.DefaultTransport`: 417 failed;
- `NewURLRewriteTransport` over a clone: 0 failed.

Both helpers forward to `http.DefaultTransport`: `fixturetransport.go:41`, and every `NewURLRewriteTransport` caller passes it.

**Count.** These are the sites that use each helper, and those whose handler can answer with no body in a test with parallel siblings. The handlers were read at each site.

| Helper | Sites | Bodyless and parallel | Where |
|---|---|---|---|
| `NewFixtureClient` | 16 (7 in tests; 8 in `seedcorpus.go`; 1 in `bulkcves.go`) | 1 | `internal/testutil/fixtureclient_test.go:30`, whose handler answers 204. The other site in that file, `:75`, is refused before forwarding, and its test requires zero hits (`:75-93`) |
| `newFixtureTransport`, called directly | 1 | 1 | `internal/testutil/fixturetransport_test.go:18-35`, a parallel test that receives a 204 through the shared default transport |
| `NewURLRewriteTransport` over `http.DefaultTransport` | 11 direct constructions in tests (the one inside `NewFixtureClient` passes `newFixtureTransport` and is counted above) | 0 | every handler writes a body. Golden feed servers write a page or `http.Error` (`goldenfeedserver.go:66-293`) |
| `http.DefaultClient` | 10 in tests | 1 helper, 3 DELETE tests | `internal/api/scim_groups_handler_test.go:108` (`scimRequest`), in the DELETE tests at `:475-551`. The handler answers 204 with no body (`scim_groups_handler.go:510`, `:546`), in a package of parallel tests with their own servers |

Not counted:
- An empty golden page would be bodyless, since `Content-Length: 0` means no body. None was found, but not every fixture was checked.
- These counts were corrected in review: Astra, turn 43.
- **Outside the three helpers, found in review: MCP.** `internal/api/mcp_http_test.go`'s `connectWithKey` (`:167-184`, `:216-219`) uses a recorder that forwards to `http.DefaultTransport`. Its parallel test of the legacy handshake (`:359-383`) sends `notifications/initialized`, which gets a bodyless 202 (`go-sdk@v1.9.1/mcp/client.go:406-409`, `mcp/streamable.go:1815-1826`). `rawPost` (`:240`) always sends a request with an ID, so it gets a body.
- **Outside the three helpers, found in review: feed User-Agent tests.** `internal/feed/util_test.go:501-522` and `:529-551` are parallel tests over the shared transport, and their handlers answer an implicit empty 200.
- `internal/feed/nvd/adapter_test.go:1684` sends no request.
