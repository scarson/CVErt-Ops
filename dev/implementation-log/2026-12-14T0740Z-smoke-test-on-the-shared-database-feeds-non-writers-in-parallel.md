# Smoke test on the shared database, feeds non-writers in parallel

## What was built

| Item | Description |
|---|---|
| `TestSmokeHealthz` | Builds its server on `testutil.NewTestDB` instead of starting its own unlabelled Postgres container; keeps the pool ping and every assertion |
| `TestAdminFeeds_*` | The eight tests that do not write the process-wide feed registry call `t.Parallel()`; the two that register a feed stay serial, with a comment saying why |
| `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md` | Plan for fix units API-U2, API-U6f and API-U6b of the 2026-12-14 test-suite audit |

## Key implementation decisions

- **The two registry writers stay serial.** Go runs a parallel test only alongside other parallel tests, so the serial writers never overlap one, and their cleanup (`ingest.ResetRegistry`) empties the registry before the next test. Run beside each other they could register the feed twice or clear each other's registration.
- **The pool ping stays.** `NewTestDB` builds its pools without connecting them, so without the ping the test would no longer fail when its database is unreachable.

## Quality checks

- **Targeted runs:** the eleven tests before (package 15.38 s, one parallel test) and after (9.02 s, nine parallel), case set the same; the ten feeds tests three times each, all passed.
- **Break test:** `/healthz` answering `"dead"` makes `TestSmokeHealthz` fail with `GET /healthz: got status "dead", want "alive"`.
- **golangci-lint:** 0 issues on `./internal/api/...`.
- **Review:** plan reviewed by the Astra collaborator in two rounds.
