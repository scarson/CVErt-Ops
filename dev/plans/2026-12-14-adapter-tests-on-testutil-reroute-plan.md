# Adapter tests on testutil/reroute: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`: U-feed-3 (SD-56, SD-43, helper request H-5 of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md` and `inventory-internal-ingest.md`), after PR #447 added `internal/testutil/reroute` (orchestrator, 14:46 UTC).

**Goal:** Delete the nine copied `redirectTransport` types (`internal/feed/{epss,ghsa,kev,mitre,msrc,nvd,osv,redhat}/adapter_test.go`, `internal/ingest/handler_archive_test.go`) and build their 54 transports with `reroute.To(serverURL)`. No production code changes.

**Architecture:** `reroute.To` (`internal/testutil/reroute/reroute.go`, standard library only, so an in-package adapter test imports it without a cycle) returns a transport that sends every request to one server, keeping path, query, headers and `Host`, on a clone of the request, through `http.DefaultTransport`. Three differences from the copies, checked per copy before converting (ta-infra's list):
1. Seven copies (ghsa, kev, mitre, nvd, osv, redhat, ingest) set the scheme and host on the caller's request; reroute works on a clone. No test in the nine files calls `RoundTrip` or reads a request's `URL.Host`, `URL.Scheme` or `Host` (`grep -n 'RoundTrip(\|\.URL\.Host\|\.URL\.Scheme\|req\.Host'`); the requests are built inside the adapters, so no test sees either value.
2. The EPSS copy forced the scheme to `http`; reroute takes it from the server URL. Every target is a plain-HTTP `httptest.NewServer` URL (no `NewTLSServer` in the nine files), so the scheme is `http` either way.
3. No copy sets `req.Host`, so every copy kept the `Host` the adapter's request carries, as reroute's clone does.
Every copy with an inner transport was given `http.DefaultTransport` at all 42 such sites, which is reroute's.

**Tech Stack:** Go 1.27, `internal/testutil/reroute`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 21, STATUS OK), plan and diff together; no findings. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `3776f762` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #452 (https://github.com/scarson/CVErt-Ops/pull/452), branch `claude/feed-reroute-transport` |

### Deviations
- The conversion is mechanical and the orchestrator specified it, so the plan was written after it, and the Astra review covers the plan and the diff in one round.
- The section comments "Fetch-level integration tests (httptest + redirectTransport)" in `ghsa`, `kev` and `nvd` now name `reroute`, because the type they named is gone.

### Discoveries
- _None._

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `3776f762` on 2026-12-14

A one-off script removed each type, its doc comment and its `RoundTrip`, replaced each `redirectTransport{...}` literal with `reroute.To(<server URL>)`, and, where the literal took a parsed `*url.URL` (`target, _ := url.Parse(ts.URL)` in `ghsa` (11), `tsURL` in `mitre` and `osv`, `target` in the ingest test), passed the server URL directly and removed the parse. `goimports` removed the imports left unused. 295 lines removed, 74 added.

Per-file construction sites (`git show origin/dev:<file> | grep -o 'redirectTransport{' | wc -l` before, `grep -o 'reroute\.To(' <file> | wc -l` after):

| File | Before | After |
|---|---:|---:|
| `internal/feed/epss/adapter_test.go` | 11 | 11 |
| `internal/feed/ghsa/adapter_test.go` | 11 | 11 |
| `internal/feed/kev/adapter_test.go` | 5 | 5 |
| `internal/feed/mitre/adapter_test.go` | 1 | 1 |
| `internal/feed/msrc/adapter_test.go` | 6 | 6 |
| `internal/feed/nvd/adapter_test.go` | 9 | 9 |
| `internal/feed/osv/adapter_test.go` | 1 | 1 |
| `internal/feed/redhat/adapter_test.go` | 9 | 9 |
| `internal/ingest/handler_archive_test.go` | 1 | 1 |
| total | 54 | 54 |

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 14:59Z (branch `claude/feed-reroute-transport`)

1. Every test in the nine files, by name, before and after: `diff-cases` SAME per package (epss 40, ghsa 53, kev 73, mitre 57, msrc 19, nvd 68, osv 56, redhat 43, ingest 1 cases).
2. Break per package, failing at the transport and dialing nothing: every `reroute.To(...)` in the file given `""`, so `RoundTrip` returns "needs a scheme and a host". Failures: epss 13, ghsa 10, kev 8, mitre 5, msrc 7, nvd 13, osv 5, redhat 8, ingest 1. Restored with `git checkout --`.
3. `--race --count 3`, lint, log, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. CI shard: `Test: Other`.
