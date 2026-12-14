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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-corpus-template` cut from `origin/dev` at `49caa068` (after PR #353, unit 1, merged). The first independent review (Astra, `codex-collab` session `cvert-testaudit-infra` turn 6) was running at 2026-12-14 08:14Z; its reply is `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-infra/turn-006.reply.md`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Strict, error-returning seed | ⬜ Not started | — | — |
| 2 — Clone helper shared by both constructors | ⬜ Not started | — | — |
| 3 — Corpus template lifecycle | ⬜ Not started | — | — |
| 4 — Proof against the real corpus | ⬜ Not started | — | — |
| 5 — Documentation and PR | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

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
- Change only `internal/testutil` and this unit's docs. `dev/testing-pitfalls.md` is claimed by another session: only the lines that state `SeedCorpus`'s cost may change (Task 5.1).
- Every commit has its `dev/implementation-log/` entry (one per PR is enough if the PR is one logical change; follow `dev/implementation-log/README.md`).
- One plain git command per Bash call; `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR.

Do NOT, anywhere in this unit:

- touch an adapter's rate limiter or any file under `internal/feed`;
- call `t.Fatal`, `t.Fatalf`, `t.Setenv` or `t.Cleanup` inside the template's `sync.Once`;
- create the corpus database with `NewTestDB` (its `DROP DATABASE` belongs to the calling test's cleanup, `postgres.go:141-146`);
- update any timestamp column of the template or a clone to "refresh" it;
- change any caller outside `internal/testutil` (the package sessions adopt `NewCorpusDB` after this merges).

---

## Phase 1 — Strict, error-returning seed

**Execution Status:** ⬜ NOT STARTED

Today `SeedCorpus` calls `t.Fatalf` inside each fetcher, registers each fixture server with `t.Cleanup`, skips a feed that returns no patches with a log line (`seedcorpus.go:69-74`), skips a missing EPSS fixture (`:390-394`) and only `t.Error`s on a nil EPSS cursor (`:411-413`). A seed that runs inside a `sync.Once` cannot use `t`, and a template must never be published partly seeded. This phase makes one strict core that returns an error; `SeedCorpus` and `GoldenPatch`/`GoldenAdvisory` wrap it.

Decision: `SeedCorpus` becomes strict too. One code path is simpler than a lenient and a strict mode, and `TestSeedCorpus` already pins every feed (fix unit 1), so a feed returning nothing already fails a test today; strictness moves that failure to every caller, which is where a broken fixture should show.

### Task 1.1: Error-returning fetchers that close their own servers

**Files:**
- Modify: `internal/testutil/seedcorpus.go` (every `fetch<Feed>Golden`, `fetchAllPatches`, `goldenFetchers`, `goldenPatchWhere`)
- Test: `internal/testutil/seedcorpus_internal_test.go` (new, `package testutil`)

Change each fetcher's signature from `func(t *testing.T, projectRoot string) []feed.CanonicalPatch` to `func(projectRoot string) ([]feed.CanonicalPatch, error)`. Inside, every `t.Fatalf(...)` becomes `return nil, fmt.Errorf("<feed>: ...: %w", err)`, and `t.Cleanup(srv.Close)` becomes `defer srv.Close()`: the fetch finishes inside the function, so the server is no longer needed after it returns. `fetchAllPatches(adapter, cursor) ([]feed.CanonicalPatch, error)`. `goldenPatchWhere` calls the fetcher and turns an error into `t.Fatalf("%s: %v", caller, err)`; the "missing from fixtures" failure stays as it is. Keep building every client with `newFixtureClient(originalBase, srv)` (unit 1), so every fetch stays bound to its own fixture server.

**Step 1 (red):** in the new internal test file, `TestFetchAllPatches_ReturnsAdapterError`: a fake `feed.Adapter` whose `Fetch` returns an error; `fetchAllPatches` must return it (wrapped, `errors.Is`). It does not compile until the signature changes.
**Step 2:** run it through the runner (`--pkg ./internal/testutil --run TestFetchAllPatches_ReturnsAdapterError`), expect BUILD_FAIL.
**Step 3:** change the signatures as above.
**Step 4:** run `TestFetchAllPatches_ReturnsAdapterError`, `TestSeedCorpus`, `TestSeedCorpus_ParallelCallers` (all PASS).
**Step 5:** commit: `test(testutil): golden fetchers return errors and close their servers`.

### Task 1.2: One strict seed core

**Files:**
- Modify: `internal/testutil/seedcorpus.go`
- Test: `internal/testutil/seedcorpus_internal_test.go`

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
// golden EPSS scores. It fails on any feed that yields no patches, a missing EPSS
// fixture, or EPSS scoring no CVE: the corpus is a fixture, and a partial one must
// never reach a test. logf receives one line per feed.
func seedCorpus(ctx context.Context, s *store.Store, feeds []corpusFeed, logf func(string, ...any)) (SeedStats, error)
```

The body is today's `SeedCorpus` loop with errors returned instead of `t.Fatalf`, the zero-patch branch returning `fmt.Errorf("%s produced no patches", name)`, and `applyEPSSGolden(ctx, s.DB(), projectRoot) (int, error)` returning errors for a missing fixture, a failed `Apply`, a nil cursor, and zero scored CVEs. The source name passed to `merge.Ingest` is the feed name (today they are equal for every feed). `SeedCorpus(t, db)` becomes:

```go
func SeedCorpus(t *testing.T, db *TestDB) SeedStats {
	t.Helper()
	stats, err := seedCorpus(context.Background(), db.Store, corpusFeeds, t.Logf)
	if err != nil {
		t.Fatalf("SeedCorpus: %v", err)
	}
	return stats
}
```

**Step 1 (red):** `TestSeedCorpusCore_FailsOnEmptyFeed`: `seedCorpus(ctx, nil, []corpusFeed{{"empty", func(string) ([]feed.CanonicalPatch, error) { return nil, nil }}}, t.Logf)` returns an error naming `empty`. (A nil store is never reached: the error comes before any ingest.) `TestSeedCorpusCore_ReturnsFetchError`: a feed whose fetch returns an error; the error is returned and names the feed.
**Step 2:** run, expect BUILD_FAIL.
**Step 3:** implement.
**Step 4:** run the two new tests, `TestSeedCorpus`, `TestSeedCorpus_ParallelCallers`, and `internal/merge`'s `TestMaterialHash_GoldenCorpusMatchesPins` (the corpus must be unchanged).
**Step 5:** commit: `test(testutil): one strict, error-returning corpus seed`.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: is every former t.Fatalf now an error that reaches the caller,
and is no fixture server left open after its fetch?). Run further rounds
only while the previous round produced material findings.
```

---

## Phase 2 — Clone helper shared by both constructors

**Execution Status:** ⬜ NOT STARTED

### Task 2.1: Extract `cloneDB`

**Files:**
- Modify: `internal/testutil/postgres.go:118-187`

Pure refactor, no behaviour change. Split `NewTestDB` into the cluster start and a new internal function:

```go
// sharedCluster starts the binary's cluster on first use and returns it.
func sharedCluster(t *testing.T) *cluster

// cloneDB creates a database from template on c, opens the superuser and app-role
// pools on it, and registers its cleanup: pools closed, then the database dropped
// WITH (FORCE). It is NewTestDB's body with the template as a parameter.
func cloneDB(t *testing.T, c *cluster, template string) *TestDB
```

`NewTestDB(t)` becomes `return cloneDB(t, sharedCluster(t), templateDBName)`. Keep every existing comment (they describe the code as it is) next to the code it describes.

**Step 1:** no new test: this is a refactor; the existing tests are the guard.
**Step 2:** run `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup`, `TestCheckRunner_RequiresRun` (PASS).
**Step 3:** commit: `refactor(testutil): clone helper shared by test database constructors`.

---

## Phase 3 — Corpus template lifecycle

**Execution Status:** ⬜ NOT STARTED

### Task 3.1: `corpusTemplate` and `NewCorpusDB`

**Files:**
- Create: `internal/testutil/corpus.go`
- Test: `internal/testutil/corpus_internal_test.go` (new, `package testutil`)

```go
// ABOUTME: Test helper that gives each test its own database holding the golden corpus.
// ABOUTME: The corpus is seeded once per test binary into a template that NewCorpusDB clones.

// corpusDBName is the sealed template every NewCorpusDB database is cloned from.
const corpusDBName = "cvert_ops_corpus"

// corpusTemplate prepares one corpus template database on a cluster, once.
// Tests build their own with a different name and seed to exercise first use and
// failure without touching the binary's shared template.
type corpusTemplate struct {
	name  string
	seed  func(ctx context.Context, s *store.Store) error
	once  sync.Once
	err   error
	seeds atomic.Int32 // times seed ran; read by tests
}

var sharedCorpus = &corpusTemplate{name: corpusDBName, seed: seedGoldenCorpus}

// seedGoldenCorpus is the shared template's seed: the strict core, silent.
func seedGoldenCorpus(ctx context.Context, s *store.Store) error {
	_, err := seedCorpus(ctx, s, corpusFeeds, func(string, ...any) {})
	return err
}

// NewCorpusDB returns a TestDB backed by a new database cloned from the binary's
// corpus template: the migrated schema plus the corpus SeedCorpus produces, and
// nothing else. The first call in a binary prepares the template; concurrent first
// callers wait for it. Clock-written columns (date_modified_canonical, ingested_at,
// first-seen dates) hold the time the template was seeded, which is earlier than
// the calling test. The database and pools are cleaned up via t.Cleanup.
func NewCorpusDB(t *testing.T) *TestDB {
	t.Helper()
	c := sharedCluster(t)
	if err := sharedCorpus.prepare(context.Background(), c); err != nil {
		t.Fatalf("prepare corpus template: %v", err)
	}
	return cloneDB(t, c, sharedCorpus.name)
}

// prepare creates, seeds and seals the template on c the first time it is called,
// and returns the same result to every caller. On failure it drops the partial
// database, so no clone can ever see it.
func (ct *corpusTemplate) prepare(ctx context.Context, c *cluster) error {
	ct.once.Do(func() { ct.err = ct.build(ctx, c) })
	return ct.err
}
```

`build` does, in order, returning the first error (and on any error after step 1, dropping the database with `ALTER DATABASE ... IS_TEMPLATE false` if needed, then `DROP DATABASE IF EXISTS ... WITH (FORCE)`, and joining any drop error with `errors.Join`):

1. `CREATE DATABASE <name> TEMPLATE cvert_ops_template` on `c.admin`.
2. Open a superuser `pgxpool` on it exactly as `cloneDB` does (same `ParseConfig`, `store.DefaultQueryExecMode`); `s := store.New(pool)`.
3. `ct.seeds.Add(1)`; `err := ct.seed(ctx, s)`.
4. Close `s.DB()` (the `*sql.DB` `store.New` opened, `internal/store/store.go:47-55`), then `pool.Close()`. Both always, also when the seed failed.
5. If the seed failed: drop and return the error, wrapped with the template name.
6. `ALTER DATABASE <name> WITH ALLOW_CONNECTIONS false IS_TEMPLATE true` on `c.admin`.

All identifiers through `pgx.Identifier{...}.Sanitize()`, as `postgres.go` does. No `t` anywhere in `build`.

**Steps (red first for each test below; each test builds its own `corpusTemplate` with name `"corpus_test_" + <random hex>` and a cheap fake seed, registers a cleanup that runs `ALTER DATABASE ... IS_TEMPLATE false` and `DROP DATABASE IF EXISTS ... WITH (FORCE)` on `shared.admin`, calls `t.Parallel()`, gets the cluster with `c := sharedCluster(t)` and calls `ct.prepare(ctx, c)` on its own `corpusTemplate` value, never on `sharedCorpus`; `corpusTemplate` holds a `sync.Once`, so it is always used through a pointer):**

- `TestCorpusTemplate_PreparesOnceForConcurrentCallers`: fake seed `CREATE TABLE corpus_marker (x int); INSERT INTO corpus_marker VALUES (1)` via `s.DB()`. Eight goroutines call `prepare` at once behind a start barrier (a closed channel); all return nil; `seeds.Load() == 1`; three `cloneDB` calls give three distinct `current_database()` names, each with one `corpus_marker` row; after those three subtests end (their cleanups ran), a fourth `cloneDB` still succeeds.
- `TestCorpusTemplate_FailedSeedFailsEveryCallerAndLeavesNoDatabase`: fake seed inserts the marker row, then returns `errors.New("seed failed halfway")`. Eight concurrent callers each get an error wrapping that one (`errors.Is` on a sentinel); `seeds.Load() == 1`; a ninth call after them returns the same error without running the seed again (`seeds` still 1); `pg_database` has no row with the template's name.
- `TestCorpusTemplate_IsSealedAndClosed`: after a successful `prepare`, `SELECT datallowconn, datistemplate FROM pg_database WHERE datname = $1` gives `false, true`; `SELECT count(*) FROM pg_stat_activity WHERE datname = $1` gives 0; connecting with the superuser URL pointed at the template fails with SQLSTATE `55000` ("is not currently accepting connections"), checked through `errors.As` into `*pgconn.PgError` — not any connection error.
- `TestNewCorpusDB_DropsDatabaseAtCleanup`: the shape of `TestNewTestDB_DropsDatabaseAtCleanup`, with `NewCorpusDB` (uses the real shared template, so it also proves first use of the shared template works).
- `TestNewCorpusDB_ClonesAdvanceSequencesIndependently`: two `NewCorpusDB` clones; `nextval('alert_event_feed_seq')` twice in clone A; clone B's first `nextval` equals clone A's first.

Run each through the runner as it is written, see it fail for the stated reason, implement, see it pass.

**Commit:** `test(testutil): corpus template database and NewCorpusDB`.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: can any path publish a template with an open connection or a
partial seed; can a failed prepare leave a database behind; does Run's
container termination still clean everything up?). Run further rounds
only while the previous round produced material findings.
```

---

## Phase 4 — Proof against the real corpus

**Execution Status:** ⬜ NOT STARTED

### Task 4.1: Equivalence with a direct seed

**Files:**
- Test: `internal/testutil/corpus_test.go` (new, `package testutil_test`) for the black-box tests; helpers it needs stay in that file.

`TestNewCorpusDB_MatchesSeedCorpus` (`t.Parallel()`): database A = `NewTestDB` + `SeedCorpus`; database B = `NewCorpusDB`. For every base table in schema `public` except `schema_migrations` (`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`):

1. row counts in A and B are equal;
2. rows are equal after normalization: read `SELECT to_jsonb(t) FROM <table> t` from each, decode each row into `map[string]any`, replace the value of every *generated* column with `value == nil` (a bool), re-encode with `json.Marshal` (sorted keys), sort the strings, compare the slices.

Generated columns are (a) every column whose `column_default` contains `now()` or `gen_random_uuid()` (from `information_schema.columns`), plus (b) the columns written by a statement's clock rather than a default: `cves.date_match_inputs_changed` (merge's Go clock, `internal/merge/pipeline.go:212-220`) and `cves.date_epss_updated` (`internal/store/queries/cves.sql:269-281`). The test fails if a column in list (b) no longer exists, so the list cannot rot silently. Every other column, fixture-derived dates included, is compared exactly. If a table's rows reference a generated UUID of another table (none found when this plan was written), the comparison fails and shows it; extend the normalization then, do not drop the table.

3. `feed_sync_state` and `feed_fetch_log` have 0 rows in B (asserted by name, because `TestCheckIntegration_GoldenCorpusNoCursors` in `internal/api` depends on it).

Then `TestNewCorpusDB_SiblingClonesAreIdentical`: two `NewCorpusDB` databases compared with the same table walk and **no** normalization: they are copies of one template.

Break test (required, quote the failing line in the PR): temporarily make `seedGoldenCorpus` skip the EPSS step; `TestNewCorpusDB_MatchesSeedCorpus` must fail on `cves` (`epss_score`). Restore with `git checkout -- internal/testutil/seedcorpus.go`.

**Commit:** `test(testutil): corpus clones match a direct seed`.

### Task 4.2: Clone privacy and the app role

**Files:**
- Test: `internal/testutil/corpus_test.go`

- `TestNewCorpusDB_ClonesArePrivate`: clones A and B. In A: `UPDATE cves SET description_primary = 'changed in A' WHERE cve_id = (SELECT min(cve_id) FROM cves)` and `MustCreateOrg`. B: that CVE's description is the original and `SELECT count(*) FROM organizations` is 0. Then a clone C created after those writes: same checks. C shows the template stayed clean without opening a connection to the template. A plain `NewTestDB` has 0 CVEs.
- `TestNewCorpusDB_AppRoleReadsCorpusAndRLSHolds`: in a clone, `tdb.AppStore.DB()` reads `SELECT count(*) FROM cves` = 71 (the corpus is global). Create an org and a watchlist through the superuser store (`MustCreateOrg`, `CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "w", sql.NullString{})`); the superuser sees 1 watchlist; `tdb.AppStore.DB()` without `app.org_id` set sees 0 (fail-closed RLS, `CLAUDE.md` "Tenant isolation").

**Commit:** `test(testutil): corpus clones are private and keep RLS`.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: would each test fail if NewCorpusDB returned the template
itself, a shared clone, or a clone of the migrated template?). Run further
rounds only while the previous round produced material findings.
```

---

## Phase 5 — Documentation and PR

**Execution Status:** ⬜ NOT STARTED

### Task 5.1: Cost line in testing-pitfalls

**Files:**
- Modify: `dev/testing-pitfalls.md`, section 9, the bullet "Speed matters — `SeedCorpus` takes ~10s (Docker startup)" only.

Replace that bullet's text with the measured cost and the alternative: `SeedCorpus` takes about 14 s on a quiet host, and up to 48 s under load (`dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 4); a test that only needs the corpus uses `testutil.NewCorpusDB(t)`, a clone in well under a second. No other line of that file changes (another session holds it).

### Task 5.2: Log entry, lint, PR

- `dev/implementation-log/<UTC>-corpus-template-database.md` per `dev/implementation-log/README.md`.
- `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
- PR to `dev` titled `test(testutil): corpus template database and NewCorpusDB`. Body: targeted runs with STATUS lines and log paths; the case set (`test-targeted cases` before and after; only additions); every break test with its failing line; the corpus-equivalence result; a note that callers outside `internal/testutil` are unchanged and adopt `NewCorpusDB` in their own PRs (default adopters: `internal/alert` 4, `internal/store` 3, `internal/api` 1 now and 2 more after their fixture takes a database; `internal/merge` keeps `SeedCorpus`); the Astra review rounds.
- Update this plan's Execution Status (separate commit after the work, per the contract).
