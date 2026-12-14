# Golden tests on testutil's per-feed golden servers: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: the server half of U-feed-4 (SD-57, helper request H-7, of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md`), after PR #446 put one golden server per feed in `internal/testutil/goldenfeedserver.go` (orchestrator, about 12:15 UTC).

**Goal:** The `nvd`, `mitre`, `redhat` and `msrc` golden tests, and the NVD seeding of the `epss` golden test, build their fixture server with `testutil.NewNVDGoldenServer`, `NewMITREGoldenServer`, `NewRedHatGoldenServer` or `NewMSRCGoldenServer` and call `CheckAtCleanup(t)`, in place of their own handlers. Each test keeps its own adapter, `Fetch` call and assertions; no fixture file changes. No production code changes.

**Architecture:** The constructors return `(*testutil.GoldenFeedServer, error)`; the type embeds `*httptest.Server`, so the client is `testutil.NewFixtureClient(base, srv.Server)`. Each server answers only the adapter's real path with GET and refuses a request carrying `apiKey` or `Authorization`; `CheckAtCleanup` closes it at the end of the test and fails the test if any request was refused. A constructor error fails the test with `t.Fatalf`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 20, STATUS OK), plan and diff together; no correctness findings, one low-priority note on testutil (Discoveries). `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `d354b7ff` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #448 (https://github.com/scarson/CVErt-Ops/pull/448), branch `claude/feed-golden-shared-servers` |

### Deviations
- The conversion is mechanical and the orchestrator specified it, so the plan was written after it, and the Astra review covers the plan and the diff in one round.
- `internal/feed/msrc/golden_test.go` logged the number of CSAF documents it had read (`len(csafByName)`); the test no longer reads them, so the log line reports the server's request count. It was a log line, not an assertion.
- The comment on `seedNVDForEPSS` said it duplicated testutil's NVD fetch rather than importing it; that is no longer true of the server, and the comment now says the pages come from `NewNVDGoldenServer` and the function runs the adapter and the merge itself.

### Discoveries
- No golden test made a request the stricter servers refuse; the Red Hat golden list names no CVE without a detail file.
- The shared constructors find the fixtures from the repository root, which testutil derives from `runtime.Caller` (`internal/testutil/seedcorpus.go:119-121`, `goldenfeedserver.go:98-100`); the golden tests used package-relative `testdata` paths before. Under `go test -trimpath` that root is module-relative and the lookup could fail. Neither CI nor the campaign runs tests with `-trimpath` (the Dockerfile uses it for the binary build only), and `SeedCorpus` already works this way; passed to the orchestrator for the infra session, which owns testutil.

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `d354b7ff` on 2026-12-14

In each of the five files, the block from reading the fixture directory to `t.Cleanup(srv.Close)` becomes:

```go
srv, err := testutil.NewXGoldenServer()
if err != nil {
	t.Fatalf("X golden server: %v", err)
}
srv.CheckAtCleanup(t)
```

and the client is `testutil.NewFixtureClient(base, srv.Server)`. The NVD golden helper returns `srv.Requests()` for the request count it logged. Unused imports were removed with `goimports`. 207 lines removed, 26 added.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 12:19Z (branch `claude/feed-golden-shared-servers`)

1. Every test in the five golden files, by name, before and after: `diff-cases` SAME for each package.
2. Break tests, each restored with `git checkout --`:
   - A wrong fixture answer per package: an asserted CVE ID changed in the NVD page (`nvd golden_test.go:43: CPEMatches = [], want ...`); an empty Red Hat list (`golden_test.go:40: expected non-zero patches`); an empty MSRC `changes.csv` (`golden_test.go:44: expected non-zero patches`); an empty MITRE archive (`golden_test.go:111: expected non-zero patches`).
   - The constructor errors fail the test rather than skip it: no NVD page (`nvd golden_test.go:145` and `epss golden_test.go:44`: "NVD golden server: ... no .json pages"); no MSRC CSAF file (`msrc golden_test.go:19`: "MSRC golden server: ... no CSAF files").
3. `--race --count 3`, lint, log, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. CI shard: `Test: Other`.
