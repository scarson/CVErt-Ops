# Corpus Template (`NewCorpusDB`) Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Give tests a private database that already holds the golden corpus, cloned in about 0.07 s from a template seeded once per test binary, instead of running `SeedCorpus` (13 to 48 s) in every test.

**Architecture:** The shared Postgres cluster in `internal/testutil` gains a second, lazily prepared template database, `cvert_ops_corpus`. It is cloned from the migrated template, seeded once through the real feed adapters, merge pipeline and EPSS `Apply`, closed, sealed (`ALLOW_CONNECTIONS false`, `IS_TEMPLATE true`), then cloned per caller by `NewCorpusDB(t)` exactly as `NewTestDB` clones the migrated template. `SeedCorpus(t, db)` keeps ingesting directly for tests that verify the pipeline. The seed becomes one strict, error-returning function used by both.

**Tech Stack:** Go 1.27, PostgreSQL 18 (`CREATE DATABASE ... TEMPLATE`), pgx v5 / `pgxpool`, testcontainers-go, the campaign runner `test-targeted`.

**Campaign context:** test-suite audit of 2026-12-14, area `infra`, fix unit 3 (findings INFRA-1 and INFRA-17). Design and its properties: `dev/test-suite-audits/2026-12-14/inventory-seedcorpus.md` section 6 (authoritative; this plan implements it). Binding constraints from the orchestrator's review: no change to any adapter's rate limiter; the template is seeded strictly; corpus data only in the template; every seeding handle closed before the template is published; the template lives in the existing owner-labelled container and is never reused across binaries. Depends on fix unit 1 (`dev/plans/2026-12-14-seedcorpus-without-setenv.md`, no `t.Setenv`; every fixture client built by `newFixtureClient` in `internal/testutil/fixturetransport.go`, PR #353) being on `origin/dev`: this plan's branch is cut after it merges.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 3 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 8: "executable as written"; its two wording corrections applied)
**Overall:** All six phases committed on the feature branch; PR to `dev` open (see table). After-run: 61 cases pass, only additions against the baseline. Branch `claude/test-audit-corpus-template` cut from `origin/dev` at `49caa068` (after PR #353, unit 1, merged). Review round 1 (Astra, `codex-collab` session `cvert-testaudit-infra` turn 6, 2026-12-14) returned 11 findings, all applied in `9e95b06b`. Round 2 (turn 7) resolved 7 of them and left 7 small corrections (EPSS count semantics, a negative validator test, panic and closed-pool tests, the catalog check on empty tables, the query for tables with no normalized column, timing wording, the subtest barrier), all applied in `6b66f3c5`; round 3 (turn 8) resolved them.

All phases ship in one PR. A phase's banner records its commit on the feature branch when the phase is committed (🚧 with the SHA); it becomes ✅ SHIPPED, with the merge SHA, when the PR merges. The contract's "reachable on the default branch" check applies from that point.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 0 — Baseline | ✅ Done (no commit) | — | 29 cases pass at `49caa068` code; `TestSeedCorpus` 25.37 s; log `20261214T082742Z-infra-u3-before.jsonl` |
| 1 — Strict, error-returning seed | 🚧 Committed, PR open | `bec05df0` | 8 testutil + 3 merge cases pass |
| 2 — Clone helper shared by both constructors | 🚧 Committed, PR open | `ce3f5c2b` | 4 cases pass |
| 3 — Corpus template lifecycle | 🚧 Committed, PR open | `b37b04fd` | 26 cases pass; 2 break tests red |
| 4 — Proof against the real corpus | 🚧 Committed, PR open | `6afdd91e`, `580b9334` | equivalence break test red |
| 5 — Documentation and PR | 🚧 Committed, PR open | `7e452615` (its testing-pitfalls edit later withdrawn) | after-run 61 cases; lint 0 issues; PR review 2 rounds, mergeable |

### Deviations
- Task 3.1: the concurrent first-use test has no start channel; its eight parallel subtests already start together when the group function returns (see the task's note).
- Task 3.1: `cloneDB` and the seeding pool open pools through a new `openPool` helper in `postgres.go`, and the app-role login became two constants, so the two pool configurations are not duplicated.
- Task 5.1: the `dev/testing-pitfalls.md` bullet is taken out of the PR at the orchestrator's request (the file is held by another session); the sentence waits in the infra handoff (see the task's note).

### Discoveries
- One existing corpus caller asserts a clock-written column against its own start (`internal/api/cves_fix_status_test.go:97-100`); see Phase 5, "Adopting `NewCorpusDB`".

---

## Rules for every task

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (sections 7, 9 and 16) and dev/implementation-pitfalls.md (DB-17)
Follow TDD: write failing test → implement → verify green. Cover the
error paths and edge cases as you write the tests — that is part of
writing them, not a separate audit afterwards.
```

```
BEFORE marking this task complete:
1. Review tests against dev/testing-pitfalls.md
2. Run tests and confirm green
If any test assertion races, flakes, or fails nondeterministically, the
fix is deterministic synchronization (a channel, a sync.WaitGroup, a
barrier) — NOT assertion removal or weakening. If synchronization cannot
make the assertion pass reliably, STOP and raise it to the orchestrator.
Do not ship a weaker test.
```

Campaign rules (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, binding):

- Run tests only through the runner, by name: `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> --run <Name>... --label infra-u3-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra`. Never `go test` directly on a DB-backed package; never `--db no`; never `--whole-package`.
- Change only `internal/testutil` and this unit's docs. `dev/testing-pitfalls.md` is claimed by another session: only the bullet that states `SeedCorpus`'s cost may change (Task 5.1).
- Every commit has its own `dev/implementation-log/` entry (`dev/implementation-log/README.md`; `CLAUDE.md` "Development Workflow").
- One plain git command per Bash call; `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR.
- Tasks that share a file (1.1 in Phase 1; 4.1 and 4.2 in `corpus_test.go`) run one after another, never concurrently.

Do NOT, anywhere in this unit:

- touch an adapter's rate limiter or any file under `internal/feed`;
- call `t.Fatal`, `t.Fatalf`, `t.Setenv` or `t.Cleanup` inside the template's `sync.Once`;
- create the corpus database with `NewTestDB` (its `DROP DATABASE` belongs to the calling test's cleanup, `postgres.go:141-146`);
- update any timestamp column of the template or a clone to "refresh" it;
- change any caller outside `internal/testutil` (the package sessions adopt `NewCorpusDB` after this merges).

---

## Phase 0 — Baseline

**Execution Status:** ✅ DONE 2026-12-14T08:27Z (no commit): the 16 tests below ran, 29 cases passed, `TestSeedCorpus` took 25.37 s (log `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/20261214T082742Z-infra-u3-before.jsonl`; name list `u3-before-tests.txt` beside it)

### Task 0.1: Case set and timings before any change

On the branch at its base, before any code change:

1. Run every top-level test of `internal/testutil` by name except `TestRyuk_ReapsOrphanedContainers` (list them with `go test -list '.*' ./internal/testutil`; that compiles and runs nothing), label `infra-u3-before`. Save the log path.
2. `test-targeted cases --log <that log> --status` into the PR notes; this is the "before" case set (`CAMPAIGN.md` section 7).
3. Record `TestSeedCorpus`'s elapsed (a direct seed) from that log.

No commit.

---

## Phase 1 — Strict, error-returning seed

**Execution Status:** 🚧 COMMITTED at `bec05df0` on 2026-12-14 (branch `claude/test-audit-corpus-template`, PR open); becomes ✅ SHIPPED with the merge SHA

Today `SeedCorpus` calls `t.Fatalf` inside each fetcher, registers each fixture server with `t.Cleanup`, skips a feed that returns no patches with a log line (`seedcorpus.go`, the loop in `SeedCorpus`), skips a missing EPSS fixture and only `t.Error`s on a nil EPSS cursor (`seedcorpus.go:378-381,397-399`). A seed that runs inside a `sync.Once` cannot use `t`. This phase makes one strict core that returns an error; `SeedCorpus` and `GoldenPatch`/`GoldenAdvisory` wrap it.

Decision: one strict path for both. No caller relies on leniency (the fixture-first api callers create tenant and feed-state data before seeding, `internal/api/check_integration_test.go:53-57,240-245,488-490`, `internal/api/openapi_security_test.go:48-67`; none needs a missing feed to succeed). Direct callers get the per-feed strictness below; the template additionally validates the pinned counts before it is sealed (Task 3.1), because a partial feed (a Red Hat detail that 404s and is skipped, `internal/feed/redhat/adapter.go:469-474`; EPSS rows the adapter skips, `internal/feed/epss/adapter.go:256-281,322-334`) still yields patches and scores.

### Task 1.1: One strict core, error-returning fetchers, closed adapters

**Files:**
- Modify: `internal/testutil/seedcorpus.go` (every `fetch<Feed>Golden`, `fetchAllPatches`, `goldenFetchers`, `goldenPatchWhere`, `SeedCorpus`, `applyEPSSGolden`, the `feedDef` type and loop)
- Modify: `internal/testutil/seedcorpus_test.go` (the `TestSeedCorpus` comment, lines 14-19, still describes the helper's leniency: rewrite it to say the helper fails on an empty feed and the test pins the counts)
- Create: `internal/testutil/seedcorpus_internal_test.go` (`package testutil`)

Write the tests first (they do not compile until the change is made), then the change, in one commit.

Tests (red: BUILD_FAIL, then green):
- `TestFetchAllPatches_ReturnsAdapterErrorAndClosesAdapter`: a fake adapter whose `Fetch` returns an error and which implements `io.Closer` with a close counter; `fetchAllPatches` returns the error (`errors.Is`) and the adapter was closed exactly once.
- `TestFetchAllPatches_ClosesAdapterAfterLastPage`: a fake adapter returning one page with `LastPage: true`; closed exactly once.
- `TestSeedCorpusCore_FailsOnEmptyFeed`: `seedCorpus(ctx, nil, []corpusFeed{{"empty", <fetch returning nil, nil>}}, t.Logf)` returns an error naming `empty` (the nil store is never reached).
- `TestSeedCorpusCore_ReturnsFetchError`: a feed whose fetch errors; the error is returned and names the feed.
- `TestApplyEPSSGolden_FailsWithoutFixture`: `applyEPSSGolden` pointed at a project root with no `scores.csv.gz` returns an error. (`applyEPSSGolden` takes the project root, so the test passes `t.TempDir()`.)
- `TestApplyEPSSGolden_FailsWhenNothingIsScored`: on an empty `NewTestDB` (no CVE rows), the golden EPSS apply updates no CVE and stages all 21 fixture scores (`internal/feed/epss/adapter.go:291-302,379-398`, `internal/store/queries/cves.sql:275-298`). The function returns an error that `errors.Is` `errNoEPSSScores`, and `epss_staging` holds 21 rows.

Change:

```go
// corpusFeed is one feed of the corpus, in merge-precedence order (PLAN.md §5.1).
type corpusFeed struct {
	name  string
	fetch func(projectRoot string) ([]feed.CanonicalPatch, error)
}

// corpusFeeds is the order SeedCorpus and the corpus template ingest in.
var corpusFeeds = []corpusFeed{
	{"nvd", fetchNVDGolden}, {"mitre", fetchMITREGolden}, {"ghsa", fetchGHSAGolden},
	{"osv", fetchOSVGolden}, {"kev", fetchKEVGolden}, {"msrc", fetchMSRCGolden},
	{"redhat", fetchRedHatGolden},
}

// seedCorpus ingests feeds through the merge pipeline into s, then applies the
// golden EPSS scores. It fails on a feed that yields no patches, a missing EPSS
// fixture, or an EPSS apply after which no CVE has a score. logf receives one
// line per feed.
func seedCorpus(ctx context.Context, s *store.Store, feeds []corpusFeed, logf func(string, ...any)) (SeedStats, error)
```

- Each fetcher becomes `func(projectRoot string) ([]feed.CanonicalPatch, error)`: every `t.Fatalf` becomes `return nil, fmt.Errorf("<feed>: ...: %w", err)`; `t.Cleanup(srv.Close)` becomes `defer srv.Close()`; the client stays `newFixtureClient(originalBase, srv)` (unit 1).
- `fetchAllPatches(adapter feed.Adapter, cursor json.RawMessage) ([]feed.CanonicalPatch, error)` closes the adapter on every exit when it implements `io.Closer` (MITRE and OSV hold an archive, `internal/feed/mitre/adapter.go:94-109,135-143,172-179`, `internal/feed/osv/adapter.go:137-139`; the loop runs with `context.Background()`, so nothing else releases it).
- `applyEPSSGolden(ctx, db *sql.DB, projectRoot string) (int, error)` returns errors for a missing fixture, a failed `Apply` and a nil cursor, and `errNoEPSSScores` (a package-level sentinel) when no CVE in the database has a score after the apply. The count it returns is every scored CVE, as today (`seedcorpus.go:401-405`), so seeding a database twice still succeeds; the template's validation (Task 3.1) pins the exact 21.
- `SeedCorpus(t, db)` is `stats, err := seedCorpus(context.Background(), db.Store, corpusFeeds, t.Logf); if err != nil { t.Fatalf("SeedCorpus: %v", err) }; return stats`.
- `goldenPatchWhere` calls the fetcher and turns its error into `t.Fatalf("%s: %v", caller, err)`; the "missing from fixtures" failure stays.

Run: the six new tests, `TestSeedCorpus`, `TestGoldenPatch_NVDInParallelTest`, and in `internal/merge` `TestMaterialHash_GoldenCorpusMatchesPins`, `TestSeedCorpus_StoresOnlyCanonicalEcosystems` and `TestIngest_DistroFixRecordsFirstSeen` (exercises `GoldenAdvisory`, `internal/merge/fix_first_seen_integration_test.go:53-60`). All PASS; the corpus is unchanged.

Commit: `test(testutil): one strict, error-returning corpus seed`, with its log entry.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: is every former t.Fatalf now an error that reaches the caller,
and is no fixture server or archive left open after its fetch, on success or
error?). Run further rounds only while the previous round produced material
findings.
```

---

## Phase 2 — Clone helper shared by both constructors

**Execution Status:** 🚧 COMMITTED at `ce3f5c2b` on 2026-12-14 (PR open)

### Task 2.1: Extract `sharedCluster` and `cloneDB`

**Files:**
- Modify: `internal/testutil/postgres.go:118-187`

Pure refactor, no behaviour change:

```go
// sharedCluster checks that TestMain called Run, starts the binary's cluster on
// first use, and returns it.
func sharedCluster(t *testing.T) *cluster

// cloneDB creates a database from template on c, opens the superuser and app-role
// pools on it, and registers its cleanup: pools closed, then the database dropped
// WITH (FORCE). It is NewTestDB's body with the template as a parameter.
func cloneDB(t *testing.T, c *cluster, template string) *TestDB
```

`sharedCluster` keeps `checkRunner` before `clusterOnce`. `cloneDB` uses `c.admin`, a value copy of `c.url`, both pool configurations, and the existing cleanup order. Both call `t.Helper()`. `NewTestDB(t)` becomes `t.Helper(); return cloneDB(t, sharedCluster(t), templateDBName)`. Every existing comment stays next to the code it describes. Closing the stores' `*sql.DB` handles (INFRA-25) is a separate unit; do not add it here.

Run `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup`, `TestCheckRunner_RequiresRun` (PASS). Commit: `refactor(testutil): clone helper shared by test database constructors`, with its log entry.

---

## Phase 3 — Corpus template lifecycle

**Execution Status:** 🚧 COMMITTED at `b37b04fd` on 2026-12-14 (PR open)

### Task 3.1: `corpusTemplate`, `NewCorpusDB`, and their lifecycle tests

**Files:**
- Create: `internal/testutil/corpus.go`
- Create: `internal/testutil/corpus_internal_test.go` (`package testutil`)

Write the tests below first (BUILD_FAIL), then the implementation, in one commit.

Design:

```go
// ABOUTME: Test helper that gives each test its own database holding the golden corpus.
// ABOUTME: The corpus is seeded once per test binary into a template that NewCorpusDB clones.

// corpusDBName is the sealed template every NewCorpusDB database is cloned from.
const corpusDBName = "cvert_ops_corpus"

// corpusTemplate prepares one corpus template database on a cluster, once. Tests
// build their own, with another name and seed, to exercise first use and failure
// without touching the binary's shared template. Always used through a pointer
// (it holds a sync.Once).
type corpusTemplate struct {
	name     string
	seed     func(ctx context.Context, s *store.Store) error
	validate func(ctx context.Context, s *store.Store) error
	once     sync.Once
	err      error
}

var sharedCorpus = &corpusTemplate{name: corpusDBName, seed: seedGoldenCorpus, validate: validateGoldenCorpus}

// NewCorpusDB returns a TestDB backed by a new database cloned from the binary's
// corpus template: the migrated schema plus the corpus SeedCorpus produces, and
// nothing else. The first call in a binary prepares the template; concurrent first
// callers wait for it. Clock-written columns (date_modified_canonical, ingested_at,
// first-seen dates) hold the time the template was prepared and are never
// refreshed. The database and pools are cleaned up via t.Cleanup.
func NewCorpusDB(t *testing.T) *TestDB {
	t.Helper()
	return cloneFromTemplate(t, sharedCorpus)
}

// cloneFromTemplate prepares ct on the shared cluster and clones it. NewCorpusDB
// and the lifecycle tests go through it.
func cloneFromTemplate(t *testing.T, ct *corpusTemplate) *TestDB {
	t.Helper()
	c := sharedCluster(t)
	if err := ct.prepare(context.Background(), c); err != nil {
		t.Fatalf("prepare corpus template %s: %v", ct.name, err)
	}
	return cloneDB(t, c, ct.name)
}

// errPrepareInterrupted is the result left behind if build panics: the Once is
// done either way, and no caller may then see a usable template.
var errPrepareInterrupted = errors.New("corpus template preparation did not finish")

func (ct *corpusTemplate) prepare(ctx context.Context, c *cluster) error {
	ct.once.Do(func() {
		ct.err = errPrepareInterrupted
		ct.err = ct.build(ctx, c)
	})
	return ct.err
}
```

`seedGoldenCorpus(ctx, s)` calls `seedCorpus(ctx, s, corpusFeeds, func(string, ...any) {})`. `validateGoldenCorpus(ctx, s)` checks the pinned counts that `TestSeedCorpus` checks (`internal/testutil/seedcorpus_test.go:35-68`): 71 rows in `cves`, 21 with `epss_score`, and the advisories per `source_name` in `cve_sources` (`nvd` 29, `mitre` 39, `ghsa` 12, `osv` 68, `kev` 10, `msrc` 3, `redhat` 5), compared as an exact map so an unexpected source also fails; it returns an error naming the first mismatch (for a map mismatch, the source). The two places hold the numbers independently on purpose: the test is the corpus's own check, the validation guards publication.

`build(ctx, c) (err error)` (named return, so the deferred cleanup can add to it):

1. `CREATE DATABASE <name> TEMPLATE cvert_ops_template` on `c.admin`. If this fails, return the error (nothing exists to clean).
2. From here, a deferred cleanup runs unless the template was published: with a fresh `context.Background()` (not `ctx`), `dropTemplate(cleanupCtx, c.admin, name)`, and its error joined to `err` (`err = errors.Join(err, dropErr)`), so every caller of a failed build sees a failed cleanup. The defer also runs while a panic unwinds; then no error is returned, and later callers get `errPrepareInterrupted`.
3. `seedTemplate(ctx, url) (err error)`, an inner function with a named return, so both handles close before step 4 on every exit, panic included: open a superuser `pgxpool` on the database exactly as `cloneDB` does; `s := store.New(pool)`; immediately `defer` one function that calls `s.DB().Close()` (joining its error to `err`) and then `pool.Close()`; then `if err := ct.seed(ctx, s); err != nil { return err }; return ct.validate(ctx, s)`. `build` returns its error if non-nil.
4. `ALTER DATABASE <name> WITH ALLOW_CONNECTIONS false IS_TEMPLATE true` on `c.admin`. Mark published only after it returns nil.

`dropTemplate(ctx, admin, name) error` is idempotent: if `pg_database` has the name with `datistemplate`, `ALTER DATABASE <name> WITH IS_TEMPLATE false` first (PostgreSQL refuses to drop a database marked as a template, even with `FORCE`), then `DROP DATABASE IF EXISTS <name> WITH (FORCE)` as a separate statement. The lifecycle tests' cleanups use it too. All identifiers go through `pgx.Identifier{...}.Sanitize()`. No `t` anywhere in `build` or `dropTemplate`.

Tests (each calls `t.Parallel()`; the first five build their own `corpusTemplate` named `"corpus_test_" + <8 random bytes hex>` with a fake seed and `validate` returning nil, and register a cleanup after `sharedCluster(t)` that calls `dropTemplate(context.Background(), shared.admin, name)` and reports its error with `t.Errorf`; a fake seed counts its own calls in a closure variable, an `atomic.Int32`):

- `TestCorpusTemplate_ConcurrentFirstUseSeedsOnceAndClones`: fake seed `CREATE TABLE corpus_marker (x int); INSERT INTO corpus_marker VALUES (1)` through `s.DB()`. A grouping `t.Run("group", ...)` registers eight parallel subtests, then closes the start channel before its function returns; each subtest calls `t.Parallel()`, waits on the channel, (**Deviation:** implemented without the channel: the testing package already starts the parallel subtests together when the group function returns, so the channel added nothing.) calls `cloneFromTemplate(t, ct)`, checks `current_database()` and one `corpus_marker` row, and writes the name into its own slot of a fixed-length `names [8]string`. Nothing waits for the children to signal readiness: Go runs parallel subtests only after their parent's function returns, and `-parallel` may be below eight (`testing.go:1958-1960,2140-2145` in the Go source). After the group returns, the seed ran once, the eight names are distinct, and a ninth `cloneFromTemplate` still succeeds (the first clones' cleanups ran).
- `TestCorpusTemplate_FailedSeedFailsEveryCallerAndLeavesNothing`: fake seed inserts the marker row, then returns a sentinel error. Eight concurrent `ct.prepare(ctx, c)` calls all return an error that `errors.Is` the sentinel; a ninth call returns it too and the seed ran once; `pg_database` has no row for the name. A variant with `validate` returning a sentinel (seed succeeded) behaves the same.
- `TestCorpusTemplate_InterruptedPrepareLeavesNothing`: the fake seed keeps `s.DB()` and `s.Pool()` in closure variables, then panics with a sentinel value. The test calls `ct.prepare` in a function that recovers, and requires the recovered value to be that sentinel. A second `prepare` returns an error that `errors.Is` `errPrepareInterrupted`; the seed ran once; the kept handles are closed (as in the next test); `pg_database` has no row for the name.
- `TestCorpusTemplate_ClosesSeedingHandles`: the fake seed keeps `s.DB()` and `s.Pool()` in closure variables. After a successful `prepare`, `Ping` on the `*sql.DB` returns an error whose text is `sql: database is closed`, and `Acquire` on the pool returns an error whose text is exactly `closed pool` (`puddle.ErrClosedPool`, `github.com/jackc/puddle/v2@v2.2.2/pool.go:23,371`, returned unwrapped by `pgxpool/pool.go:614-617`; compared by text because importing `puddle` would make it a direct dependency in `go.mod`, a file outside this unit); the same after a failed seed (a second template).
- `TestCorpusTemplate_IsSealed`: after a successful `prepare`, `SELECT datallowconn, datistemplate FROM pg_database WHERE datname = $1` gives `false, true`; `SELECT count(*) FROM pg_stat_activity WHERE datname = $1` gives 0; a `pgx.Connect` with the superuser URL pointed at the template fails with a `*pgconn.PgError` whose `Code` is `55000` (checked with `errors.As`), not some other error.
- `TestValidateGoldenCorpus_RejectsPartialFeed` (shared template): on a `NewCorpusDB` clone, `validateGoldenCorpus(ctx, tdb.Store)` returns nil. Delete one `cve_sources` row with `source_name = 'redhat'` (exactly one row affected; no foreign key references `cve_sources`). `validateGoldenCorpus` then returns an error naming `redhat`. This exercises the real validator against the partial-feed case without another seed.
- `TestNewCorpusDB_DropsDatabaseAtCleanup` (shared template): the shape of `TestNewTestDB_DropsDatabaseAtCleanup`, with `NewCorpusDB`. It first calls `NewCorpusDB` once to make sure the shared template is prepared, then times a second call and logs it (`t.Logf("warm NewCorpusDB clone: %s", elapsed)`); Task 5.2 reads that line for the clone cost.
- `TestNewCorpusDB_ClonesAdvanceSequencesIndependently` (shared template): two clones; in A, two `nextval('alert_event_feed_seq')` calls, the second greater than the first; B's first `nextval` equals A's first.

Commit: `test(testutil): corpus template database and NewCorpusDB`, with its log entry.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: can any path publish a template with an open handle or an
unvalidated seed; can a failed or interrupted prepare leave a database or a
usable result behind; does Run's container termination still clean
everything up?). Run further rounds only while the previous round produced
material findings.
```

---

## Phase 4 — Proof against the real corpus

**Execution Status:** 🚧 COMMITTED at `6afdd91e` (Task 4.1) and `580b9334` (Task 4.2) on 2026-12-14 (PR open)

Both tasks write `internal/testutil/corpus_test.go` (new, `package testutil_test`); run them one after the other.

### Task 4.1: Equivalence with a direct seed

`TestNewCorpusDB_MatchesSeedCorpus` (`t.Parallel()`): database A = `NewTestDB` + `SeedCorpus`; database B = `NewCorpusDB`.

1. The base tables of schema `public` except `schema_migrations` (`information_schema.tables`, `table_type = 'BASE TABLE'`) are the same set in A and B.
2. **Generated columns, named explicitly** in the test, with the migration each comes from:
   - `cves.date_modified_canonical`, `cves.date_first_seen` (`migrations/000002_create_cve_core.up.sql:17-18`); `cves.date_match_inputs_changed` (merge's clock, `internal/merge/pipeline.go:212-220`, `migrations/000063_match_inputs_recheck.up.sql:13`); `cves.date_epss_updated` (`internal/store/queries/cves.sql:269-276`);
   - `cve_sources.ingested_at` (`000002:89`); `cve_raw_payloads.id`, `cve_raw_payloads.ingested_at` (`000002:108,111`); `cve_references.id` (`000002:130`); `cve_affected_packages.id` (`000002:150`); `cve_affected_cpes.id` (`000002:172`); `epss_staging.ingested_at` (`000002:196`);
   - `cve_vendor_enrichment.id`, `created_at`, `updated_at` (`migrations/000029_vendor_enrichment.up.sql:6,13-14`);
   - `cve_cpe_matches.id`, `cve_cna_affected.id` (`migrations/000053_create_cve_version_ranges.up.sql:15,39`);
   - `cve_fix_first_seen.first_seen_at` (`migrations/000069_cve_fix_first_seen.up.sql:31`); its `fix_key` is deterministic and compared exactly.
   `epss_staging.as_of_date` comes from the fixture's header (`internal/feed/epss/adapter.go:212-228,390-394`), so it is compared exactly.
3. **The list is checked against the catalog**, in A: every listed column must exist (`information_schema.columns`), including the two without a default; a missing one fails the test with its name. Then, for every table that has a listed column **or** has rows in A (so `epss_staging`, normally empty after the seed, is still checked), the columns whose `column_default` contains `now()` or `gen_random_uuid()` must be exactly the list's members on that table minus the two clock-written columns without a default (`cves.date_match_inputs_changed`, `cves.date_epss_updated`); a column with such a default missing from the list fails the test with its name. Empty tenant tables with no listed column are not checked.
4. **Rows compared in PostgreSQL**, so numbers keep their exact text. For a table with listed columns: `SELECT ((to_jsonb(t) - $1::text[]) || jsonb_build_object('<col>', t.<col> IS NULL, ...))::text AS r FROM <table> t ORDER BY r`, where each key is the column name as a string literal and each `t.<col>` is the column as a sanitized identifier (`pgx.Identifier{...}.Sanitize()`). For a table with no listed column (for example `cve_search_index`): `SELECT to_jsonb(t)::text AS r FROM <table> t ORDER BY r`, with no subtraction, because a nil Go slice encodes as SQL NULL and `jsonb - NULL` is NULL (`pgx/v5@v5.9.2/pgtype/array.go:434-436`). Row counts and the sorted `r` strings must be equal. Check scan errors and `rows.Err()`.
5. `feed_sync_state` and `feed_fetch_log` have 0 rows in B (asserted by name; `TestCheckIntegration_GoldenCorpusNoCursors` in `internal/api` depends on it).

`TestNewCorpusDB_SiblingClonesAreIdentical`: two `NewCorpusDB` databases, the same table walk with **no** normalization (`SELECT to_jsonb(t)::text ... ORDER BY 1`): they are copies of one template.

Break test (required; quote the failing line in the PR): temporarily add, in `corpus.go`'s template path after `validate` succeeds and before the handles close, `UPDATE cves SET epss_score = NULL WHERE cve_id = (SELECT min(cve_id) FROM cves WHERE epss_score IS NOT NULL)`; `TestNewCorpusDB_MatchesSeedCorpus` must fail on `cves` with the differing row. Restore with `git checkout -- internal/testutil/corpus.go`.

Commit: `test(testutil): corpus clones match a direct seed`, with its log entry.

### Task 4.2: Clone privacy and the app role

- `TestNewCorpusDB_ClonesArePrivate`: clones A and B. In A, three writes, each checked to have changed exactly one row and to read back the new value: `cves.description_primary` of the smallest `cve_id`; `epss_score` of the smallest scored `cve_id`; one `cve_references` row's `url` (smallest `id`). Then `MustCreateOrg` in A. B still has the three original values (read from B before A's writes, and again after) and 0 rows in `organizations`. A clone C created after those writes has the same original values and no org: C shows the template stayed clean without a connection to it. A plain `NewTestDB` has 0 rows in `cves`.
- `TestNewCorpusDB_AppRoleReadsCorpusAndRLSHolds`: in one clone, `tdb.DB()` and `tdb.AppStore.DB()` report the same `current_database()`, and the app store's `current_user` is `cvert_ops_app`. The app store reads `SELECT count(*) FROM cves` = 71 (the corpus is global). Create an org (`MustCreateOrg`) and a watchlist through the superuser store (`CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "w", sql.NullString{})`); the superuser counts 1 watchlist; the app store's raw `SELECT count(*) FROM watchlists` without `app.org_id` counts 0 (fail-closed RLS); `tdb.AppStore.GetWatchlist(ctx, orgID, id)` returns the watchlist (scoped read works; `internal/store/watchlist.go:95-97`).

Commit: `test(testutil): corpus clones are private and keep RLS`, with its log entry.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: would each test fail if NewCorpusDB returned the template
itself, a shared clone, or a clone of the migrated template?). Run further
rounds only while the previous round produced material findings.
```

---

## Phase 5 — Documentation and PR

**Execution Status:** 🚧 COMMITTED at `7e452615` on 2026-12-14 (PR open; after-run log `20261214T084902Z-infra-u3-after.jsonl`)

### Task 5.1: Cost line in testing-pitfalls

**Deviation (2026-12-14, orchestrator's review of PR #377):** taken out of the PR. `dev/testing-pitfalls.md` is held by the fan-out-per-event work, and a campaign PR may edit only its lines that name a test (`CAMPAIGN.md` section 3). The file was restored from `origin/dev`. The sentence below waits in the infra handoff (`docs/handoffs/2026-12-14-test-audit-infra-handoff.md`, "Ready to dispatch"), to be applied after that work's PR merges.

`dev/testing-pitfalls.md`, section 9, the bullet "Speed matters — `SeedCorpus` takes ~10s (Docker startup)" only: `SeedCorpus` took about 14 s on a quiet host and was observed at 17.1 and 48.0 s in one measurement run, with contention suspected (`dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 4, `inventory-seedcorpus.md` section 2); a test that only needs the corpus uses `testutil.NewCorpusDB(t)`, a warm serial clone measured at 0.066 s (`inventory-db-lifecycle.md` section 4; about 0.019 s more than an empty clone, `inventory-seedcorpus.md` section 6). No other line of that file changes. Commit with its log entry.

### Adopting `NewCorpusDB` (for the package sessions)

- **First caller's cost.** The first `NewCorpusDB` in a test binary prepares the template. It runs the full seed with the adapters' real rate-limiter waits (MSRC about 3 s, Red Hat about 2.5 s), so about 14 s on a quiet host, once per binary. Concurrent first callers wait for that one seed, and every later call is a clone (0.066 s serial; 83 to 136 ms observed under load in this unit's runs).
- **Clock-written columns.** In a clone these hold the time the template was prepared, not the time the test ran: `date_modified_canonical`, `date_first_seen`, `date_match_inputs_changed`, `date_epss_updated`, every `ingested_at`, and `cve_fix_first_seen.first_seen_at`. Of the existing corpus callers, one asserts such a column relative to its own start: `internal/api` `TestGetCVEFixStatus_SeededCorpus` (`internal/api/cves_fix_status_test.go:54,97-100`) requires the `first_seen` `fixed_at` to be after `start - 1h`. On a clone that still holds whenever the template was prepared within the hour before the test, which a binary under the 600 s timeout always is, but the claim weakens from "during this test" to "during this test binary". The adopter either keeps it on the direct seed or rewords the bound. The others compare fixture dates or a fixed clock (`internal/alert/dryrun_lookback_test.go:35`), or set the timestamps themselves (`internal/alert/watchlist_cve_test.go:158-159`), and are unaffected.

### Task 5.2: After-run, lint, PR

1. Run the Phase 0 test list again plus every new test, label `infra-u3-after`; `test-targeted diff-cases --before <Phase 0 log> --after <this log>`: only additions. From the same run, record `TestSeedCorpus`'s elapsed (a direct seed) and each new test's elapsed as whole-test durations (some of them prepare or wait for the template; the equivalence test also seeds directly), and, separately, the `warm NewCorpusDB clone` line that `TestNewCorpusDB_DropsDatabaseAtCleanup` logs.
2. `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
3. PR to `dev` titled `test(testutil): corpus template database and NewCorpusDB`. Body: targeted runs with STATUS lines and log paths; the case-set diff; every break test with its failing line; the timings; a note that callers outside `internal/testutil` are unchanged and adopt `NewCorpusDB` in their own PRs (expected adopters: `internal/alert` 5, per `dev/plans/2026-12-14-test-audit-alert-corpus.md` where `TestProductMatch_SeededCorpus` stays on the corpus; `internal/store` 3; `internal/api` 1 now and 2 more after their fixture takes a database; `internal/merge` keeps `SeedCorpus`); the Astra review rounds; "Full suite: not run".
4. Update this plan's Execution Status (separate commit after the work, per the contract), and send the orchestrator one line.
