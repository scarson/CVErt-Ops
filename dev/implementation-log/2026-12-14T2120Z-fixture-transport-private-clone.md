# 2026-12-14 21:20Z — The fixture transport forwards through a private clone

**Plan:** `dev/plans/2026-12-14-fixture-transport-private-clone-plan.md` (evidence table, connection cost).

**What was built.**
- `testutil.newFixtureTransport`, behind `NewFixtureClient`, now forwards through its own `http.DefaultTransport.(*http.Transport).Clone()`.
- Its doc comment cites the Go source on why.
- A serial regression test, `TestNewFixtureClient_SurvivesCloseIdleConnectionsOnTheDefaultTransport`.

**Why.**
- It has the same race as `reroute.To` before PR #470. `httptest.Server.Close` closes the default transport's idle connections, and for a bodyless response `readLoop` pools the connection before handing the response over.
- The orchestrator decided to fix the shared-transport sites that get bodyless responses in parallel tests (decision D15 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`). `NewFixtureClient` and `newFixtureTransport` each had one such site in testutil's own tests.

**Decisions.**
- **`NewURLRewriteTransport` is not changed.** Its callers pass the transport themselves and get bodies.
- **The test checks `ContentLength == 0`,** the condition `readLoop` uses to take the bodyless branch, so it cannot pass on the wrong path.

**Quality checks.**
- Probe through `NewFixtureClient`: 377 of 3,000 failed with "CloseIdleConnections called" before, 0 after.
- Regression test, under `-race`: failed 20 of 20 runs before, passed 200 of 200 after.
- Case sets SAME: the golden tests of epss, mitre, msrc, nvd and redhat, and testutil's fixture, corpus, seed and bulk tests, 53 cases.
- Corpus digest: identical in all 57 tables.
- One `SeedCorpus` dialled 8 connections before and 8 after.
- Lint: 0 issues.
- Astra review, turn 46: mergeable; all four findings applied.
