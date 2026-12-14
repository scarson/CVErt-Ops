# Golden feed servers Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Export one constructor per feed from `internal/testutil` that returns the local server for that feed's golden fixtures (NVD, MITRE, MSRC, Red Hat). Use them in `seedcorpus.go`, so that the feeds' golden tests can drop their own copies.

**Architecture:** A `GoldenFeedServer` embeds `*httptest.Server`. It counts requests, answers with a 404 every request it has no fixture for, records each one, and reports them as one error. One constructor per feed holds that feed's routing. Each constructor returns an error rather than taking a `testing.TB`, because `seedCorpus`'s core runs under the corpus template's `sync.Once`, which has no test.

**Tech Stack:** Go 1.27.5, `net/http/httptest`.

**Context:**
- **Source:** test-suite audit of 2026-12-14, infra area. The orchestrator assigned this unit, at the request of `store-data` (PR #436), for inventory items SD-57 and H-7: about 160 duplicated lines across seedcorpus and the four golden tests.
- **Out of scope:** converting the golden tests (`store-data` does that), changing any fixture file, and KEV, OSV, GHSA and EPSS.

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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-golden-servers` cut from `origin/dev`. Before-runs taken 2026-12-14T11:49Z, all passing:
- `internal/testutil`, the 20 corpus tests in `runs/infra/u10-tests.txt`: 34 cases (`20261214T114921Z-infra-u10-before-testutil.jsonl`).
- `internal/api`, three `TestGetCVE_*` NVD and MITRE callers (`u10-api.txt`): 3 cases (`20261214T114949Z-infra-u10-before-api.jsonl`).
- `internal/merge`, four NVD and MITRE callers (`u10-merge.txt`): 4 cases (`20261214T115003Z-infra-u10-before-merge.jsonl`).
- `internal/alert`, `TestProductMatch_AcceptanceCNAThenNVD`: 1 case (`20261214T115011Z-infra-u10-before-alert.jsonl`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Servers, tests, seedcorpus adoption | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

## What the existing servers do

The two sides were compared on 2026-12-14. For each feed, the seedcorpus fetcher is `internal/testutil/seedcorpus.go`, and the golden test is `internal/feed/<feed>/golden_test.go`.

| Feed | Serves | Differences |
|---|---|---|
| NVD | `.json` pages from `internal/feed/nvd/testdata/golden` in name order, one per request, any path. `Date: Tue, 11 Mar 2026 10:00:00 GMT` (the cursor depends on it) and `Content-Type: application/json`. 404 past the last page | The golden test fails on zero pages and returns its request count. The 404 text differs |
| MITRE | `cvelistV5.zip` for any path and method, `application/zip` | none |
| MSRC | a path ending `/changes.csv` gets `changes.csv` (`text/csv`); a path ending `.json` whose last segment names a file in `csaf/` gets that file; anything else 404 | The golden test fails on zero CSAF files |
| Red Hat | a path ending `/cve.json` gets `list.json`; a path containing `/cve/CVE-` gets `detail/<id>.json`; anything else 404; `application/json` on every answer | seedcorpus refuses an ID containing `/`, `\` or `..`. The golden test has that refusal missing, plus a `/cve.json?` match that can never fire |

None checks request headers. Fixture coverage is complete: Red Hat has 5 list CVEs and 5 detail files, and MSRC has 3 `changes.csv` rows and 3 CSAF files.

## Design

**`GoldenFeedServer`** (new file `internal/testutil/goldenfeedserver.go`):

```go
// GoldenFeedServer serves one feed's golden fixtures. It answers every request
// it has no fixture for with an error status and records it, so a test can
// fail on a request its fixtures do not cover.
type GoldenFeedServer struct {
	*httptest.Server
	requests   atomic.Int64
	mu         sync.Mutex
	unexpected []string
}

func (s *GoldenFeedServer) Requests() int64   // requests received, expected or not
func (s *GoldenFeedServer) Unexpected() error // nil, or one error naming every unexpected request
func (s *GoldenFeedServer) CloseAtCleanup(t testing.TB) // t.Cleanup: Close, then t.Errorf with Unexpected() if non-nil
```

Every constructor wraps its feed's handler in one shared handler. It counts each request, then refuses and records, in this order:
- **A non-GET method:** 405, recorded as `"<METHOD> <path>: method not allowed"`.
- **A credential header:** a request carrying `apiKey` or `Authorization` gets 400, recorded as `"<METHOD> <path>: credential header <name> sent to a fixture server"`. The header value is never logged. This check is stricter than either current side. It matches the EPSS golden server, and `NewFixtureClient` already removes these headers.
- **No fixture:** when the feed handler reports it has none, 404, recorded as `"<METHOD> <path>: no fixture"`.

The feed handler has the signature `func(w http.ResponseWriter, r *http.Request) bool`. It returns false when it has no fixture, and the shared handler then writes the 404 and records the request.

**Constructors.** Each one reads its fixtures when called and returns a wrapped error when they are missing:
- **`NewNVDGoldenServer() (*GoldenFeedServer, error)`**
  - It requires path `/rest/json/cves/2.0`, the NVD adapter's `apiURL`.
  - It serves the next page with both headers above. A request past the last page is recorded as `"... no fixture page left"`.
  - Zero `.json` pages is a constructor error.
- **`NewMITREGoldenServer() (*GoldenFeedServer, error)`**
  - It requires path `/CVEProject/cvelistV5/archive/refs/heads/main.zip`, the MITRE adapter's `bulkZIPURL`.
- **`NewMSRCGoldenServer() (*GoldenFeedServer, error)`**
  - It serves `/csaf/advisories/changes.csv`, and `/csaf/advisories/<dir>/<file>` when `<file>` names a CSAF fixture. These come from the MSRC adapter's `baseURL` plus the `changes.csv` path.
  - Zero CSAF files is a constructor error.
- **`NewRedHatGoldenServer() (*GoldenFeedServer, error)`**
  - It serves `/hydra/rest/securitydata/cve.json` (the query string is ignored), and `/hydra/rest/securitydata/cve/<id>.json` when `<id>` matches `^CVE-\d{4}-\d{4,}$` and `detail/<id>.json` exists. These come from the adapter's `baseURL` plus `cve.json`, and `cve/` plus the ID. The pattern is stricter than seedcorpus's traversal refusal and implies it.
  - `Content-Type: application/json` goes only on served fixtures.

Each exported constructor finds fixtures from `goldenProjectRoot()`. An unexported form takes a project root, `newNVDGoldenServer(projectRoot string)` and so on, which the seedcorpus fetchers call with the `projectRoot` they receive.

**Strictness change on routing.** The current servers serve NVD and MITRE for any path, and MSRC and Red Hat by suffix. The constructors require the adapters' real paths. If an adapter changes its URL, the golden fetch now fails with the recorded path instead of passing on a fixture served at a path the adapter no longer uses.

**seedcorpus adoption.** `fetchNVDGolden`, `fetchMITREGolden`, `fetchMSRCGolden` and `fetchRedHatGolden` each call the unexported constructor and `defer srv.Close()`. They fetch through `NewFixtureClient(<upstream>, srv.Server)` as now. After a fetch with no error, each returns `srv.Unexpected()` if that is non-nil. A fetch error is returned first, as now. Adapter construction, cursors and `fetchAllPatches` do not change.

## Phase 1 — Servers, tests, seedcorpus adoption

**Execution Status:** ⬜ NOT STARTED

### Task 1.1: `GoldenFeedServer` and the four constructors, test first

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/goldenfeedserver.go`
- Create: `internal/testutil/goldenfeedserver_test.go`, in package `testutil_test`, exported API only

The tests need no Docker, so they are pure and parallel:
- **One test per constructor, a serving case.** Each GETs the real adapter path(s) and compares the body byte for byte with the fixture read from `../feed/<feed>/testdata/golden`; the test's working directory is `internal/testutil`. It also checks the content type and, for NVD, the `Date` header.
- **One test per constructor, a no-fixture case.** Each sends a GET for another path and requires a 404, an `Unexpected()` error naming that path, and `Requests()` counting it.
- **NVD:** past the last page, 404 and recorded.
- **Red Hat:** `/hydra/rest/securitydata/cve/..%2Fsecret.json` and `cve/CVE-1.json` get 404 and are recorded.
- **MSRC:** an unknown CSAF name gets 404 and is recorded.
- **Shared refusals:**
  - a POST gets 405 and is recorded;
  - `apiKey` and `Authorization` each get 400 and are recorded, and the recorded text does not contain the header value.
- **`CloseAtCleanup`:** with a fake `testing.TB` (a struct that embeds `testing.TB` and records `Errorf` and `Cleanup`), it calls `Errorf` once after an unexpected request and not after a clean one, and the server is closed afterwards.
- **Constructor errors:** the unexported forms, run from an internal test against a temporary root, return an error for a missing fixture directory, zero NVD pages and zero CSAF files. That file is `internal/testutil/goldenfeedserver_internal_test.go`.

Write the tests, run them red (undefined symbols), implement, and run them green.

### Task 1.2: seedcorpus uses the constructors

**Files:** Modify `internal/testutil/seedcorpus.go`, the four fetchers only.

Replace each inline server as in Design. Remove the imports that become unused. Do NOT change `fetchGHSAGolden`, `fetchOSVGolden`, `fetchKEVGolden`, `applyEPSSGolden` or any fixture.

### Task 1.3: Evidence

- **After-runs:** the same four sets as the before-runs, then `test-targeted diff-cases` for each, which must report `STATUS: SAME`. `TestSeedCorpus` and `TestValidateGoldenCorpus_*` exercise all four fetchers. The callers exercise NVD and MITRE through `GoldenPatch`.
- **Break:** with the shared handler serving no-fixture requests silently (no record), the no-fixture tests fail.
- **Race:** `-race` on the new tests plus `TestSeedCorpus`.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/...`.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from a perspective the tasks did not apply, namely the golden tests that will adopt the constructors. Check that each still gets what it relies on: the NVD request count, the MITRE incremental fetch from a cursor (the same URL), and MSRC's `NewUnlimited` adapter, which is unaffected.
