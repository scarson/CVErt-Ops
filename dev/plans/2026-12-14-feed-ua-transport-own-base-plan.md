# UserAgentTransport tests use their server's own transport

**Goal:** `TestUserAgentTransport_SetsUA` and `TestUserAgentTransport_DoesNotOverride` (`internal/feed/util_test.go`) stop failing with "http: CloseIdleConnections called" when another parallel test closes its `httptest.Server`.

**Architecture:** test-only change. Each test's `UserAgentTransport` forwards through `srv.Client().Transport`, the server's own `*http.Transport`, instead of `http.DefaultTransport`. Both tests stay parallel; names and assertions do not change. No production change and no `internal/testutil` change.

**Tech Stack:** Go 1.27.5, `net/http`, `net/http/httptest`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round (Astra turn 023, plan and diff together, no findings, one wording nit applied)
**Overall:** 1/1 phases shipped.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — tests forward through the server's transport | ✅ Shipped | `fcc9e986` | PR #474 merged at `8fcab085` |

### Deviations
- _None yet._

### Discoveries
- `UserAgentTransport.RoundTrip` (`internal/feed/util.go:202-207`) sets `User-Agent` on the caller's request. `net/http.RoundTripper`'s contract says a round tripper should not modify the request. Production code, so recorded for the orchestrator, not changed here. Fixed afterwards at Sam's direction: `dev/plans/2026-12-14-feed-ua-transport-clone-request-plan.md`.
- Other feed tests that pass `http.DefaultTransport` (`epss`, `ghsa`, `kev`, `osv` golden tests) get responses with bodies, and a connection with a body is pooled only after `RoundTrip` returns, so they are outside the gap. `nvd/adapter_test.go:1684` (`TestFetch_InvalidCursor`) sends no request.

## Cause

Found by ta-infra in PR #470 (`reroute.To` forwards through a private transport). In Go 1.27.5, for a response with no body, `readLoop` puts the connection in the idle pool (`net/http/transport.go:2561`) before it hands the response to `RoundTrip` (`:2568`). `httptest.Server.Close` calls `CloseIdleConnections` on `http.DefaultTransport` (`net/http/httptest/server.go:515`). If any other test's server closes in that gap, it closes this test's in-flight connection and the request can fail with "http: CloseIdleConnections called" (when the transport sees the response before the close, it still returns it, so not every close in the gap fails; `net/http/transport.go:3114-3126`). Both tests are parallel, use `Base: http.DefaultTransport`, and their handlers write no body.

## Phase 1 — tests forward through the server's transport

**Execution Status:** ✅ SHIPPED at `fcc9e986` on 2026-12-14 (PR #474 merged at `8fcab085`)

Files: `internal/feed/util_test.go` only.

1. Measure first, with a temporary probe file that is never committed (`internal/feed/zz_ua_probe_test.go`): an `httptrace.ClientTrace` `PutIdleConn` hook on the request context calls `http.DefaultTransport.(*http.Transport).CloseIdleConnections()` when `err` is nil, which closes the pool inside the gap on every request. It drives `UserAgentTransport` 500 times in each test's shape (header preset or not) with each base, counts failures, and fails if the hook never ran. Same pattern as `TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport` in PR #470.
2. In both tests replace `Base: http.DefaultTransport` with `Base: srv.Client().Transport`. Nothing else changes: `t.Parallel()`, the handlers, the requests and both assertions stay.
3. Evidence: the probe before and after; the `internal/feed` case set before and after (`test-targeted diff-cases`, expected SAME, 85 cases); a break per test (`UserAgentTransport.RoundTrip` sets a wrong header, or always overrides) still turns that test red, restored with `git checkout --`; `--race --count 3` on the two tests; `golangci-lint run --allow-parallel-runners ./internal/feed/`.

Do NOT: make the tests serial, add a shared helper, change `internal/testutil`, or change `UserAgentTransport`.

CI shard: `internal/feed` runs in the "Test: Other" job (`.github/workflows/ci.yml`), not one of the API or Store shards.
