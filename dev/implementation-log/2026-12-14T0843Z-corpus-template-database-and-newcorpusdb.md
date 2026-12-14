# Corpus template database and NewCorpusDB

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 3 (test-suite audit, infra area, corpus template unit; findings INFRA-1 and INFRA-17)

## What was built

`internal/testutil/corpus.go`:

- **`NewCorpusDB(t)`** returns a private database that already holds the golden corpus. It is cloned from `cvert_ops_corpus`, a template prepared once per test binary on the shared cluster.
- **`corpusTemplate.prepare`** runs `build` inside a `sync.Once` and caches the result. It sets the result to `errPrepareInterrupted` before calling `build`, so a panic in `build` leaves later callers an error and never a template that looks ready.
- **`build`** steps:
  1. Create the database from `cvert_ops_template`.
  2. Seed and validate it through a superuser store (`seedTemplate`). That store's `*sql.DB` and pool close in a defer on every exit, a panic included.
  3. Seal it with `ALTER DATABASE ... WITH ALLOW_CONNECTIONS false IS_TEMPLATE true`.

  Until the seal succeeds, a deferred `dropTemplate` runs with a fresh context. Its error joins the returned one.
- **`dropTemplate`** clears `IS_TEMPLATE` first, because PostgreSQL refuses to drop a template database even with `FORCE`. It returns nil if the database does not exist.
- **`validateGoldenCorpus`** checks the pinned counts before the template is published: 71 CVEs, 21 with an EPSS score, and the advisory count of every source as an exact map. A feed that loses some of its records still yields patches, so the seed's per-feed checks alone do not catch it.
- **`postgres.go`** gains `openPool` (the deployment's query mode) and the app-role login constants. Both pools of `cloneDB` and the seeding pool are opened through `openPool`.

## Decisions and gotchas

- The concurrent first-use test registers eight parallel subtests in a group, with no start channel. The testing package starts parallel subtests together when the group function returns, so a channel would add nothing. This is recorded in the plan's Deviations.
- The pool's closed state is checked by its error text, `closed pool`. That is `puddle.ErrClosedPool`, which pgx returns unwrapped. Importing puddle would make it a direct dependency in `go.mod`.
- The test that checks for no sessions on the sealed template polls `pg_stat_activity` for up to 5 s, as `CREATE DATABASE` itself waits. The pool sends its terminate messages before `prepare` returns, but each server process exits on its own schedule.
- `defer rows.Close() //nolint:errcheck` matches the store package's convention. `rows.Err` is checked after the loop.

## Tests

`internal/testutil/corpus_internal_test.go`:
- Five tests build a private template with a fake seed: concurrent first use; failed seed or validation; interrupted prepare; handles closed; sealed (`datallowconn=false`, `datistemplate=true`, no sessions, connecting fails with SQLSTATE 55000).
- Three tests use the shared corpus:
  - `TestValidateGoldenCorpus_RejectsPartialFeed`: delete one Red Hat advisory, and validation must name `redhat`.
  - `TestNewCorpusDB_DropsDatabaseAtCleanup`, which also logs a warm clone's time.
  - `TestNewCorpusDB_ClonesAdvanceSequencesIndependently`.

## Quality checks

- Red: BUILD_FAIL (`20261214T083827Z-infra-u3-p3-red.jsonl`).
- Green: the 8 new tests and the 3 tests of the `cloneDB` path, 26 cases (`20261214T083959Z-infra-u3-p3-green.jsonl`). A warm `NewCorpusDB` clone took 83 ms while ten other tests ran.
- Break tests (`20261214T084146Z-infra-u3-p3-break.jsonl`), each failing for the right reason:
  - Without the sentinel line: `prepare after the panic = <nil>, want corpus template preparation did not finish`.
  - Sealed without `ALLOW_CONNECTIONS false`: `template datallowconn=true datistemplate=true, want false, true` and `connected to the sealed template; want the connection refused`.

  The file was restored and is byte-identical (`cmp`) to the version that passed.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
