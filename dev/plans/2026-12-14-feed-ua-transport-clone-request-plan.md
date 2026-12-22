# UserAgentTransport sets the agent on a clone of the request

**Goal:** `feed.UserAgentTransport.RoundTrip` (`internal/feed/util.go`) stops modifying the caller's `*http.Request`. `net/http.RoundTripper`'s contract (`net/http/client.go:130-134`) says a round tripper should not modify the request, except to consume and close its body.

**Architecture:** a product fix under TDD, in its own PR (campaign rules, section 9). Sam approved it on 2026-12-14 after PR #474 recorded it as a discovery. When the header is missing, `RoundTrip` takes a shallow copy of the request with its own header map and sets `User-Agent` on the copy. A request that already has an agent is passed on as it is. What goes on the wire is unchanged.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds (Astra turns 024 and 025): one should-fix (Clone deep-copies Trailer), one plan wording nit and two test nits, all applied; turn 025 had no production findings
**Overall:** 1/1 phases shipped; PR #479 merged at `77af5ee0` on 2026-12-14.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — RoundTrip copies the request before setting the agent | ✅ Shipped | `b124ba3e`, `1bb51c42`, `741aed21` (test nits) | PR #479 merged at `77af5ee0` |

### Deviations
- Step 2: a shallow copy (`WithContext` plus a cloned header map) replaced `req.Clone`, and a second test was added. Astra turn 024 found that `Clone` deep-copies `Trailer`. See Phase 1, step 2.

### Discoveries
- _None yet._

## Phase 1 — RoundTrip copies the request before setting the agent

**Execution Status:** ✅ SHIPPED at `b124ba3e`, `1bb51c42` and `741aed21` (test nits) on 2026-12-14 (PR #479 merged at `77af5ee0`)

Files: `internal/feed/util.go` (`UserAgentTransport.RoundTrip`) and `internal/feed/util_test.go` (two new tests). The tests go after `TestWrapClientWithUA_Idempotent`, away from the lines PR #474 changed.

Callers: every feed adapter builds its client with `feed.WrapClientWithUA` (`epss`, `generic`, `ghsa`, `kev`, `mitre`, `msrc`, `nvd`, `osv`, `redhat`). No production code reads `User-Agent` back from a request after sending it (`grep -rn "User-Agent" internal cmd`, excluding tests), so nothing relies on the mutation. Every adapter sends bodyless GETs (Astra turn 024).

1. Write `TestUserAgentTransport_LeavesCallersRequestUnchanged`, which is parallel and uses `srv.Client().Transport` as its base. It sends a request with no agent and checks three things: the server sees `TestAgent/1.0`, the caller's `req.Header.Get("User-Agent")` is empty after `Do`, and the caller's headers are empty. Run it and watch it fail.
2. In `RoundTrip`, when the header is missing, take a shallow copy, `req = req.WithContext(req.Context())`, give it its own header map with `req.Header = req.Header.Clone()`, and set the agent on that map. The copy shares `Body`, `GetBody` and the `Trailer` map with the caller's request. **Deviation:** the plan first used `req.Clone`, which shipped as `b124ba3e`. `Clone` deep-copies `Trailer` (`net/http/request.go:396-400`), so trailer values a caller fills in while the body is read would not reach the forwarded request. `1bb51c42` replaced it and added `TestUserAgentTransport_KeepsCallersTrailerMap`. That test uses a capturing base transport and checks that a trailer value the caller sets afterwards is visible on the forwarded request. It failed against `Clone`.
3. Verify: both new tests pass; the `internal/feed` package root passes under `-race -count 3`; `golangci-lint` is clean. Also run `internal/feed/generic`'s `TestCSAFWalk_SendsProjectUserAgent` (the agent reaches the server on a direct request) and `TestCSAFWalk_RedirectToAnotherHostRefused` (a cross-host redirect is still refused). No test covers the agent across an accepted redirect.
4. Break: drop the header-map clone. Both new tests turn red. Restore with `git checkout --`.

Do NOT: copy the request when the caller already set an agent, which needs no copy; change `WrapClientWithUA`; or change any other test.

CI job: `internal/feed` and `internal/feed/generic` run in "Test: Other" (`.github/workflows/ci.yml`).
