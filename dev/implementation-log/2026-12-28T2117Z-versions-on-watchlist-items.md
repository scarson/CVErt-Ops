# Versions on watchlist items

## What was built

Package items on a watchlist take a version, or a package URL that holds one, for language ecosystems. An item with a version matches the CVEs that `POST /check` lists for it: affected, or not possible to evaluate. Migration 000083. The rules are in PLAN.md §9.2 ("Items with a version"), the design and Sam's decisions in `dev/plans/2026-12-28-watchlist-item-versions-design.md`.

## Key decisions

- `check.Matches` and `POST /check` share `decideAdvisory`. `store.WatchlistVersionMatches` is the one reader that evaluation, dry run, look-back, digests and event listings call.
- The candidate query selects by the check's own keys, the CNA's package URLs included. Without them the alerts could not equal the check.
- A change of a list evaluates the CVEs an added version matches, and the package's other CVEs only where the rule has an open event. So replacing a version by none does not alert on a package's history.
- The candidate query asks only whether a list holds a version. A first form also selected, per row, whether an item without a version matches, which cost every list 3 to 4 ms per CVE in planning.

## Gotchas

- The client compares the answer to an add with the item it sent. An add by package URL is answered with the ecosystem, name and version, so the client reads the URL as the server does before comparing.
- The descriptions of the MCP tools have a length limit and pinned phrases. The rules for versions are in the input schema for that reason.

## Measurements

Mastodon 4.0.2: 1,922 components from its `Gemfile.lock` and `yarn.lock`, over a corpus of 88,055 CVEs from OSV's archives of eight language ecosystems (without malware records) and the CVE Program's records of 2026-12-28, among them all 6,947 that carry a package URL. Not in it: NVD, GHSA's own feed, EPSS, KEV and distribution data. This was a one-off program over the store, `check.Evaluate` and the evaluator, not a test in the repository.

| Step | The check lists | Affected | Cannot evaluate only | Open alerts | Missing or extra |
|---|---|---|---|---|---|
| List filled | 502 | 491 | 11 | 502 | 0 |
| Every gem past its fixes | 290 | 275 | 15 | 290 | 0 |
| Old versions back | 502 | 491 | 11 | 502 | 0 |

Without versions the same list has 1,025 candidates. Every "cannot evaluate" was `cna_cannot_clear`. The dry run and the digest also gave 502.

Cost on the same corpus, medians, on 4 cores shared with the database. "5,000 CVEs" is a batch run whose events are already open. The items are packages of the corpus, not Mastodon's.

| Items | Code | One CVE, matching | One CVE, not matching | 5,000 CVEs | Dry run | Digest over the corpus |
|---|---|---|---|---|---|---|
| 100 | `main` | 10 ms | 7 ms | 142 ms | 126 ms | 249 ms |
| 100 | no versions | 10 ms | 8 ms | 159 ms | 129 ms | 241 ms |
| 100 | versions | 15 ms | 8 ms | 174 ms | 104 ms | 167 ms |
| 2,000 | `main` | 14 ms | 11 ms | 166 ms | 166 ms | 318 ms |
| 2,000 | no versions | 20 ms | 18 ms | 176 ms | 174 ms | 307 ms |
| 2,000 | versions | 33 ms | 16 ms | 211 ms | 104 ms | 496 ms |
| 10,000 | `main` | 49 ms | 46 ms | 186 ms | 327 ms | 632 ms |
| 10,000 | no versions | 33 ms | 34 ms | 207 ms | 383 ms | 555 ms |
| 10,000 | versions | 80 ms | 85 ms | 403 ms | 220 ms | 2.2 s |

Single runs vary by several milliseconds: an earlier run gave `main` 16 ms and 14 ms at 2,000 items. The dry runs at 2,000 and 10,000 items passed the candidate cap and were partial.

Two costs are the same on `main` and were left alone. Listing 100 events with `expand=rule` takes 1.5 to 4 s for a rule whose lists hold 2,000 or more items without a version. Recording new events takes about 20 to 40 ms each, so a list whose filling fires 500 alerts takes about 12 s.

## Quality checks

- `go test ./... -count=1 -timeout=600s`: all 52 packages with tests pass.
- `golangci-lint run`: 0 issues. `go vet -tags keptingest` on `internal/alert`: clean. Migration numbers in order.
- Frontend unit tests: 2,851 pass. The SPA itself did not change, only its generated API types.
- Not run: the kept full ingest measurements, which need a database that this session did not have.
