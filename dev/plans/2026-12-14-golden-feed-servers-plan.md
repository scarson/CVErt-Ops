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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turns 31 and 32). Round 1: 2 blocking findings (the NVD adopter client, a contradictory handler contract), 5 should-fix and 2 nits, all applied. Round 2: all round-1 findings resolved or partly resolved. Its one blocker, a concurrency test asking for ten distinct valid paths, which no constructor has, was applied with its four smaller points: an extensionless Red Hat ID that has a fixture, exact recorded reasons for empty credential values, recording order rather than arrival order, and the digest described as a 64-bit prefix.
**Overall:** Phase 1 committed at `c1f05035`; PR #446 (https://github.com/scarson/CVErt-Ops/pull/446) open, PR review round 1 applied. Branch `claude/test-audit-golden-servers`, cut from `origin/dev` and merged with `origin/dev` at `5edbe894`. That merge brought in PR #436, after which the four golden tests fetch through `NewFixtureClient`. It changed only test files; `seedcorpus.go`, the adapters and the migrations are untouched.

Before-runs were taken 2026-12-14T11:49-11:52Z on code identical in those paths, all passing:
- `internal/testutil`, the 20 corpus tests in `runs/infra/u10-tests.txt`: 34 cases (`20261214T114921Z-infra-u10-before-testutil.jsonl`).
- `internal/api`, three `TestGetCVE_*` callers that read NVD and MITRE golden patches (`u10-api.txt`): 3 cases (`20261214T114949Z-infra-u10-before-api.jsonl`).
- `internal/merge`, four such callers (`u10-merge.txt`): 4 cases (`20261214T115003Z-infra-u10-before-merge.jsonl`).
- `internal/alert`, `TestProductMatch_AcceptanceCNAThenNVD`: 1 case (`20261214T115011Z-infra-u10-before-alert.jsonl`).
- **Seeded-corpus digest:** each table's row count and the first 8 bytes (64 bits) of a SHA-256 over its rows in a fixed order, with the clock and random columns normalized as `corpus_test.go`'s `generatedColumns` lists them. 55 tables, 11 with rows (`runs/infra/u10-digest-before.txt`, from `20261214T115236Z-infra-u10-digest-before.jsonl`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Servers, tests, seedcorpus adoption | ✅ Committed | `c1f05035` | case sets SAME; corpus digest identical, 55 tables; 3 breaks red; race clean |

### Deviations
- Task 1.1: the record uses `r.URL.EscapedPath()`, not `r.URL.Path`, so a percent-encoded probe is recorded as sent. Routing still decides on the decoded path (`internal/testutil/goldenfeedserver.go`, `refuse`).

### Discoveries
- Break 1 showed that `TestGoldenFeedServer_RefusesCredentialHeaders` called `Unexpected().Error()` unguarded and panicked when nothing was recorded. It is fixed with a nil check (`internal/testutil/goldenfeedserver_test.go`).

## What the existing servers do

The two sides were compared on 2026-12-14, before PR #436. For each feed, the seedcorpus fetcher is `internal/testutil/seedcorpus.go`, and the golden test is `internal/feed/<feed>/golden_test.go`. PR #436 changed only the golden tests' clients, not their servers.

| Feed | Serves | Differences |
|---|---|---|
| NVD | `.json` pages from `internal/feed/nvd/testdata/golden` in name order, one per request, any path and method, with `Content-Type: application/json` and `Date: Tue, 11 Mar 2026 10:00:00 GMT`. The cursor uses the body's timestamp first and falls back to `Date` (`internal/feed/nvd/adapter.go:169-179`); the fixture carries its own timestamp. A request past the last page gets 404, and an unreadable page 500 | The golden test fails on zero pages and returns its request count. The 404 text differs |
| MITRE | `cvelistV5.zip` for any path and method, `application/zip` | none |
| MSRC | a path ending `/changes.csv` gets `changes.csv` (`text/csv`); a path ending `.json` whose last segment names a file in `csaf/` gets that file (`application/json`), in any directory; anything else 404 | The golden test fails on zero CSAF files |
| Red Hat | a path ending `/cve.json` gets `list.json`; a path containing `/cve/CVE-` gets `detail/<id>.json`, where `<id>` is the last segment with an optional `.json` trimmed, so an extensionless path is served too; anything else 404. JSON content type on served answers; `http.NotFound` overwrites it with text | seedcorpus refuses an ID containing `/`, `\` or `..`. The golden test has that refusal missing, plus a `/cve.json?` match that an ordinary query string never reaches |

None checks request headers.

## What the adapters request today

These were read from the adapters on 2026-12-14. Strict routing must accept exactly these requests.

| Feed | Requests per complete golden fetch | Evidence |
|---|---|---|
| NVD | 1: GET `/rest/json/cves/2.0` with query parameters | The adapter stops paging on `totalResults` and the cursor clock, not on a 404 (`computeNextCursor`, `internal/feed/nvd/adapter.go:261-287`). The one fixture page has `totalResults` 29, under `resultsPerPage` 2000, and its timestamp equals the cursor's `WindowEnd`, so the cursor is caught up. A request after the last page is therefore not part of a normal fetch, and is recorded |
| MITRE | 1: GET `/CVEProject/cvelistV5/archive/refs/heads/main.zip` | `bulkZIPURL` (`internal/feed/mitre/adapter.go:36`), downloaded with `feed.DownloadToTemp`, which uses `GET` (`internal/feed/util.go:260`). The incremental fetch from a cursor downloads the same archive and filters locally |
| MSRC | 4: GET `/csaf/advisories/changes.csv`, then GET `/csaf/advisories/<path>` for each of the 3 paths in `changes.csv` | `baseURL` plus the entry path (`internal/feed/msrc/adapter.go:29,382-389`) |
| Red Hat | 6: GET `/hydra/rest/securitydata/cve.json` with a query, then GET `/hydra/rest/securitydata/cve/<id>.json` for each of the 5 list CVEs | `baseURL` plus `cve.json` and `cve/` plus `url.PathEscape(id)` (`internal/feed/redhat/adapter.go:30,408,457`). A detail 404 is skipped and the fetch continues (`:469-475`), which is why the post-fetch check matters |

Fixture coverage is complete: Red Hat has 5 list CVEs and 5 detail files, and MSRC has 3 `changes.csv` paths and 3 CSAF files. The adapters also send `Accept` and `User-Agent`, which the servers accept. No other credential header needs refusing.

## Design

**Surface.** It is kept small on the orchestrator's instruction: one constructor per feed, `Unexpected()`, `CheckAtCleanup(t)`, and `Requests()` only because the NVD golden test logs its request count. There are no options and no per-test configuration.

**`GoldenFeedServer`** (new file `internal/testutil/goldenfeedserver.go`):

```go
// GoldenFeedServer serves one feed's golden fixtures. It refuses every request
// it has no fixture for, and every request that carries a credential header,
// and records each, so a fetch that strays from the fixtures can be failed.
type GoldenFeedServer struct {
	*httptest.Server
	requests   atomic.Int64
	mu         sync.Mutex
	unexpected []string
}

func (s *GoldenFeedServer) Requests() int64       // requests received, refused or not
func (s *GoldenFeedServer) Unexpected() error     // nil, or one error listing every refused request in the order they were recorded
func (s *GoldenFeedServer) CheckAtCleanup(t testing.TB) // t.Cleanup: Close the server, then t.Errorf("%v", Unexpected()) if non-nil
```

**One handler contract.** A feed handler has the signature `func(w http.ResponseWriter, r *http.Request) (refusal string)`. It writes a response and returns `""` when it serves a fixture. When it has none, it writes nothing and returns a short reason, such as `"no fixture"` or `"no fixture page left"`.

The shared handler alone records and responds to refusals. For each request it:
1. increments `requests`;
2. refuses a non-GET method: `405`, `"<METHOD> <path>: method not allowed"`;
3. refuses a request where `len(r.Header.Values(name)) > 0` for `apiKey` or `Authorization`, so an empty value counts too: `400`, `"<METHOD> <path>: credential header <name> sent to a fixture server"`. The value is never recorded;
4. otherwise calls the feed handler, and for a non-empty refusal writes `404` and records `"<METHOD> <path>: <refusal>"`.

The record is appended under `mu` **before** the response is written. So once the client has its response, `Unexpected()` already includes the refusal. The path is `r.URL.Path`.

**Constructors.** Each reads its fixtures eagerly and returns a wrapped error when a required file is missing. An exported form finds them from `goldenProjectRoot()`, and an unexported form takes a project root (`newNVDGoldenServer(projectRoot string)` and so on), which the seedcorpus fetchers call.

- **`NewNVDGoldenServer() (*GoldenFeedServer, error)`**
  - It serves only path `/rest/json/cves/2.0`.
  - It keeps its own `atomic.Int64` page index, separate from `requests`, which only a request on that path advances. A refused method, header or path consumes no page.
  - It serves the next page with both headers. Past the last page it refuses with `"no fixture page left"`.
  - Zero `.json` pages is a constructor error. Pages are read into memory at construction, so an unreadable page is a constructor error too, not a 500.
- **`NewMITREGoldenServer() (*GoldenFeedServer, error)`**
  - It serves only `/CVEProject/cvelistV5/archive/refs/heads/main.zip`, with `application/zip`.
- **`NewMSRCGoldenServer() (*GoldenFeedServer, error)`**
  - It serves `/csaf/advisories/changes.csv` (`text/csv`), and `/csaf/advisories/<p>` exactly, for each path `<p>` listed in `changes.csv`, with the file `csaf/<base(p)>` (`application/json`).
  - A wrong directory with a known file name is refused.
  - A `changes.csv` path with no CSAF file, and zero CSAF files, are constructor errors.
- **`NewRedHatGoldenServer() (*GoldenFeedServer, error)`**
  - It serves `/hydra/rest/securitydata/cve.json` (the query is not part of the path), and `/hydra/rest/securitydata/cve/<id>.json` when `<id>` matches `^CVE-\d{4}-\d{4,}$` and `detail/<id>.json` was loaded. An extensionless path is refused.
  - The list and every `detail/*.json` are read at construction. A missing list or detail directory is a constructor error. A request for a valid-looking ID with no detail file is refused at request time with `"no fixture"`, so the post-fetch check catches the skipped detail.
  - `application/json` goes on served answers.

**What strict routing changes.** Today the servers serve NVD and MITRE for any path, and MSRC and Red Hat by suffix. The constructors require the adapters' real paths, all of which are listed above. If an adapter's URL changes, its golden fetch fails with the recorded path, instead of passing on a fixture served at a path the adapter no longer uses.

**seedcorpus adoption.** `fetchNVDGolden`, `fetchMITREGolden`, `fetchMSRCGolden` and `fetchRedHatGolden` each:
1. build the server with the unexported constructor, returning its error, and `defer srv.Close()` so a panic in the fetch still closes it (`Close` is safe to call twice);
2. fetch through `NewFixtureClient(<upstream>, srv.Server)` as now, with no other change to adapter construction, cursors or `fetchAllPatches`;
3. close the server, then return `errors.Join(fetchErr, srv.Unexpected())`. The adapter's error comes first, and the recorded paths are kept even when the adapter fails, because the NVD adapter's own error does not name the path.

A seed that made an unexpected request therefore fails instead of passing quietly, including a Red Hat fetch that skipped a refused detail.

**Golden test adopters** (store-data, after this merges). Since PR #436 (`da034e41`), the four golden tests already fetch through `NewFixtureClient` and set no `NVD_API_KEY`. An adopter must keep `NewFixtureClient(<upstream>, srv.Server)`; it strips both credential headers. Through `NewURLRewriteTransport`, the NVD adapter would send any key in the environment, and every request would be refused with 400. MSRC's and Red Hat's golden tests use `NewUnlimited` adapters, which make the same requests.

## Phase 1 — Servers, tests, seedcorpus adoption

**Execution Status:** ✅ COMMITTED at `c1f05035` on 2026-12-14, PR review fixes in the next commit (PR #446 open; SHIPPED with the merge SHA when it merges)

### Task 1.1: `GoldenFeedServer` and the four constructors, test first

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/goldenfeedserver.go`
- Create: `internal/testutil/goldenfeedserver_test.go`, in package `testutil_test`, exported API only, no Docker, parallel
- Create: `internal/testutil/goldenfeedserver_internal_test.go`, in package `testutil`, for constructor errors against a temporary root

Requests in these tests go through `srv.Client()`, plain HTTP to the server, never through `NewFixtureClient`, which would strip the headers under test.

**Per constructor:**
- **Serving:** GET each real adapter path (for NVD and Red Hat with the adapters' query parameters). Compare the body byte for byte with the fixture read from `../feed/<feed>/testdata/golden`, and check the status, content type and, for NVD, `Date`. `Unexpected()` is nil afterwards.
- **Refused paths that reuse fixture names**, each a 404 with `Unexpected()` naming the path:
  - **NVD:** `/other/rest/json/cves/2.0`, sent **before** the valid request, which must then still get page 1. Also a second valid request past the last page, recorded as `no fixture page left`.
  - **MITRE:** `/CVEProject/cvelistV5/archive/refs/heads/other.zip` and `/main.zip`.
  - **MSRC:** `/other/changes.csv`, and `/csaf/advisories/2025/msrc_cve-2026-32194.json`, a known file name in the wrong directory.
  - **Red Hat:** `/other/cve.json`, `/hydra/rest/securitydata/cve/CVE-2026-31938`, extensionless for an ID that has a detail fixture (`list.json:3`), so only the extension rule refuses it. Separately, `cve/CVE-2026-0001.json`, a well-formed ID with no detail file, is refused at request time with `no fixture`, `cve/..%2Fsecret.json`, and `cve/<an existing detail id>.json` under the wrong prefix `/hydra/rest/other/cve/`.

**Shared**, on any one constructor:
- a POST gets 405;
- `apiKey` and `Authorization` get 400, each with a non-empty and an empty value. Each case asserts its exact recorded reason. For the non-empty synthetic values, a separate check asserts that the recorded text does not contain the value.

**Concurrency:** one MSRC server receives 20 concurrent requests: GET `/csaf/advisories/changes.csv` ten times, and ten distinct refused paths. Afterwards there are exactly ten 200 responses and ten 404s; `Requests()` is exactly 20; and `Unexpected()` holds exactly ten refusals, naming each refused path once, and returns the same text on a second call. No order between the concurrent requests is asserted. It runs under `-race`.

**`CheckAtCleanup`:** a fake `testing.TB` embeds `testing.TB` and records `Errorf` and `Cleanup` calls. Running the recorded cleanups calls `Errorf` once after a refused request and never after a clean run. The server is closed afterwards: a request then fails to connect.

**Constructor errors** (internal file): a missing fixture directory for each feed; zero NVD pages; zero CSAF files; a `changes.csv` path with no CSAF file; a missing Red Hat list.

Write the tests, run them red (undefined symbols), implement, and run them green.

### Task 1.2: seedcorpus uses the constructors

**Files:** Modify `internal/testutil/seedcorpus.go`, the four fetchers only, as in Design. Remove imports that become unused.

Do NOT change `fetchGHSAGolden`, `fetchOSVGolden`, `fetchKEVGolden`, `applyEPSSGolden`, any fixture, or any golden test.

### Task 1.3: Evidence

- **After-runs:** the same four sets as the before-runs, each compared with `test-targeted diff-cases`, which must report `STATUS: SAME`. `TestSeedCorpus` and `TestValidateGoldenCorpus_*` exercise all four fetchers. The callers exercise NVD and MITRE through `GoldenPatch`.
- **Seeded corpus unchanged:** rerun the uncommitted digest test, `internal/testutil/zz_corpus_digest_test.go`. It is a measurement aid, deleted before committing. All 55 lines, each a row count and a 64-bit digest prefix, must match `u10-digest-before.txt` exactly.
- **Breaks,** none needing the network, and each must turn the named tests red:
  1. the shared handler serves a refused request silently, writing 404 without recording it: the refused-path tests go red;
  2. the credential check is removed: the credential tests go red;
  3. MSRC and Red Hat routing go back to suffix matching: the wrong-prefix and wrong-directory tests go red.
- **Race:** `-race` on the new tests, plus `TestSeedCorpus`.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/...`.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from the perspective of the golden tests that will adopt the constructors. Check:
- the NVD request count;
- MITRE's incremental fetch, which requests the same URL;
- the MSRC and Red Hat `NewUnlimited` adapters;
- that each adopter keeps `NewFixtureClient`.
