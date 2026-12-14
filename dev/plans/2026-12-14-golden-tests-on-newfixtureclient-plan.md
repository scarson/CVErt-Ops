# Golden tests on testutil.NewFixtureClient: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: the client part of U-feed-4 (SD-57) and the NVD part of SD-60 of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md`, plus the replacement of the local `withoutNVDAPIKey` transport in the EPSS golden test, as the orchestrator assigned after PR #420 exported `testutil.NewFixtureClient` (message of about 11:20 UTC).

**Goal:** The `nvd`, `mitre`, `redhat` and `msrc` golden tests, and the NVD seeding of the `epss` golden test, build their fixture clients with `testutil.NewFixtureClient(originalBase, srv)`, which serves requests to `originalBase` from the test's fixture server, refuses every other destination, and removes the `apiKey` and `Authorization` headers (`internal/testutil/fixturetransport.go:12-21`). Each golden test keeps its own fixture server, adapter, `Fetch` call and assertions; no fixture file changes. The NVD golden tests no longer set `NVD_API_KEY` and run in parallel. No production code changes.

**Architecture:** Sharing the fixture *servers* themselves (SD-57's full aim) needs more than the client: the servers are written inline in `internal/testutil/seedcorpus.go` (`fetchNVDGolden`, `fetchMITREGolden`, `fetchMSRCGolden`, `fetchRedHatGolden`) and in each golden test. This unit stops at the client and reports what is missing (exported per-feed fixture-server constructors, helper request H-7), as the orchestrator asked.

**Tech Stack:** Go 1.27, `internal/testutil`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 18, STATUS OK), plan and diff together; two findings: a wording fix (applied) and a weaker caller-header check in testutil's own test (`internal/testutil/fixturetransport_test.go:45-47` checks non-empty where the removed test checked exact equality), passed to the infra session, which owns that file. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `4a0e142f` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #436 (https://github.com/scarson/CVErt-Ops/pull/436), branch `claude/feed-golden-fixture-client` |

### Deviations
- The conversion is mechanical and the orchestrator specified it, so the plan was written after it, and the Astra review covers the plan and the diff in one round.
- `TestWithoutNVDAPIKey_DropsTheHeader` (`internal/feed/epss/golden_test.go`) is removed with the transport it tested, as the orchestrator instructed; `internal/testutil/fixturetransport_test.go` tests the removal of both credential headers (`credentialHeaders`, `:16`). The case diff shows it as the one removed case. One check is weaker there: the removed test required the caller's header to stay exactly `"synthetic-key"`, while `fixturetransport_test.go:45-47` requires only that it stays non-empty; wire-level removal, empty headers included, is covered by `fixtureclient_test.go:47-55`. The infra session owns that file and has been asked to restore exact equality.
- The first EPSS break test was restored with `git checkout --` before the conversion was committed, which reverted the EPSS conversion too. It was re-applied with the same script (same diff), its runs repeated, and committed before the remaining break test.

### Discoveries
- `NewFixtureClient` does not cover U-feed-3 (one redirect transport for the eight adapter tests and `internal/ingest/handler_archive_test.go`): the adapters' in-package tests cannot import `internal/testutil` (import cycle through `seedcorpus.go`), and they need a transport that redirects every request, where `NewFixtureClient` serves one base URL and refuses the rest. H-5 (a leaf transport package) is still what U-feed-3 needs.

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `4a0e142f` on 2026-12-14

- `internal/feed/{nvd,mitre,redhat,msrc}/golden_test.go`: the `&http.Client{Transport: testutil.NewURLRewriteTransport(base, srv.URL, http.DefaultTransport)}` block becomes `testutil.NewFixtureClient(base, srv)`.
- `internal/feed/nvd/golden_test.go`: `t.Setenv("NVD_API_KEY", ...)` is removed (the fixture is one page, so the key changed no timing; the client strips any ambient key), and the 8 tests call `t.Parallel()`.
- `internal/feed/epss/golden_test.go`: the NVD seeding client is `NewFixtureClient`; `withoutNVDAPIKey` and its test are removed; the fixture server's rejection of a request carrying `apiKey` stays.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 11:33Z (branch `claude/feed-golden-fixture-client`)

1. Before and after runs of every test in the five golden files, by name; `diff-cases` SAME for `nvd`, `mitre`, `redhat`, `msrc`; `epss` removes `TestWithoutNVDAPIKey_DropsTheHeader` only.
2. `TestApply_GoldenFiles` and the NVD golden tests also pass with `--env NVD_API_KEY=would-leak-if-sent`.
3. Break tests, restored with `git checkout --`: the EPSS client without header removal (`NewURLRewriteTransport` directly), with the key set: `golden_test.go:180: fixture request carried an NVD apiKey header`. The MITRE client given a wrong base: `golden_test.go:108: ... fixture client refused request to https://github.com`.
4. `--race --count 3`, lint, log, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. CI shard: `Test: Other`.
