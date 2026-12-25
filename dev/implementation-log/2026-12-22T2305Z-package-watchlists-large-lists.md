# Package watchlists: large lists

> **Date:** 2026-12-22
> **Commits:** on `claude/package-watchlist-rules`
> **Plan:** none; the package half of `2026-12-22T1749Z-cpe-watchlists-large-lists-and-cpe-uris.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Package watchlist condition for large lists (PLAN.md §9.2) | `internal/alert/dsl/compiler.go` | Each stored package is looked up in a hash of the items by its folded name and each ecosystem that can cover its own. Without candidate IDs, packages that have no item's name are left out first |
| The same condition for digests | `internal/alert/dsl/watchlist_set.go` | The set form uses the shared condition, with the name test before it |

## Key implementation decisions

- **The keys come from the stored ecosystem.** The set form for digests compared each package with every different ecosystem of the items. Its cost followed the number of ecosystems, and for one candidate and 5,000 items it took 23 ms against 10 ms for a pairwise comparison. `Debian:12` can only be covered by `Debian` and `Debian:12`, so these are looked up instead.
- **`WatchlistPackageMatchSQL` defines the comparison and the alert event listing uses it.** `TestWatchlistPackage_MatchesPairwiseComparison` holds the rule and digest forms to it over seeded random lists.
- **Only a PyPI item gets a second key,** because only PyPI names have their separators collapsed.
- **`OFFSET 0` with candidate IDs is kept as in the CPE branch.** On this data the planner chose the lookup per CVE without it too, so only the golden SQL test notices when it is missing.
- **A stored ecosystem is read up to its 256th character.** An item's holds at most 64, so no match is lost, and a feed's text has no limit: with 10,000 colons in one ecosystem, one rule took 13 s for that CVE, and 0.08 s with the bound.
- **The items' estimate is lowered with a condition that is always true.** PostgreSQL expected 10 rows for each item from `unnest`, and does not hash more than it expects to fit in memory. The RLS policy lowers the estimate for the app role alone. For a superuser, which `.env.example` sets for development, a list of 10,000 items ran past 60 s in a batch, a dry run and a digest, and takes 0.3 to 2 s with the condition.
- **A test for package items comes first.** It costs about 0.07 ms per evaluation and keeps lists of CVEs or CPEs from reading any package.

## Measurements

PostgreSQL 18 in a container of its own with 200,000 CVEs, 918,289 packages in 26 ecosystems (distributions with releases included) and 46,000 watchlist items. One CVE in 50 has 120 packages. Settings of `dsl.PrepareRuleQueryTx`, app role, RLS bypassed as in the workers. "Stale" means statistics from the first 1% of the corpus. The machine was shared, with a load average of 7 to 19 on 4 cores.

One and two candidates, before / after, in milliseconds: the lowest elapsed time of 200 interleaved runs, planning included.

| List | 1 CVE, fresh | 1 CVE, stale | 1 CVE with 120 packages, fresh | 2 CVEs, fresh | 2 CVEs, stale |
|---|---|---|---|---|---|
| 1 package item | 1.54 / 1.73 | 1.66 / 1.76 | 1.67 / 2.31 | 1.66 / 1.78 | 1.75 / 1.88 |
| 5 | 1.66 / 1.81 | 2.17 / 2.39 | 2.17 / 2.33 | 1.63 / 1.72 | 1.64 / 1.78 |
| 20 | 1.63 / 1.73 | 1.58 / 1.81 | 3.98 / 2.39 | 1.74 / 1.74 | 1.64 / 1.83 |
| 200 | 2.20 / 2.07 | 1.84 / 2.11 | 29.7 / 2.91 | 3.15 / 2.10 | 3.22 / 3.14 |
| 5,000 | 7.15 / 9.59 | 9.86 / 12.2 | 249 / 10.4 | 15.6 / 10.4 | 17.3 / 12.1 |
| 2,000 CVE items | 2.07 / 2.22 | 3.58 / 3.77 | 2.14 / 2.27 | 2.05 / 2.21 | 3.58 / 3.69 |

Batch and dry run, before / after: CPU seconds of one `EXPLAIN (ANALYZE, BUFFERS)` run, buffers in brackets. "Cancelled" means stopped after 60 s or more.

| List | 5,000 CVEs, fresh | 5,000 CVEs, stale | no candidates, fresh | no candidates, stale |
|---|---|---|---|---|
| 5 | 5.85 (57,000) / 0.29 (20,073) | 5.30 (57,001) / 0.16 (19,202) | 5.82 (66,581) / 0.57 (22,009) | 5.56 (66,582) / 0.44 (22,008) |
| 200 | cancelled / 0.32 (20,113) | cancelled / 0.15 (19,199) | cancelled / 0.58 (22,113) | cancelled / 0.53 (22,020) |
| 5,000 | cancelled / 0.38 (20,231) | cancelled / 0.11 (19,317) | cancelled / 1.29 (15,540) | cancelled / 1.33 (15,460) |
| 4,800 of 48 ecosystems | not run / 0.44 | not run / 0.21 | not run / 0.76 | not run / 0.81 |
| 5,000 most common names | not run / 0.47 | not run / 0.17 | not run / 3.88 | not run / 2.97 |
| 2,000 CVE items | 0.41 (12,489) / 0.18 (1,335) | 0.23 (1,375) / 0.02 (495) | 0.34 (22,061) / 0.13 (10,916) | 0.10 (10,947) / 0.09 (10,947) |

The digest set (`WatchlistCVESetSQL`), before / after, in CPU seconds with fresh statistics. With stale statistics and with none, the after form took 0.36 to 3.0 s.

| List | 5,000 changed CVEs | 200,000 changed CVEs |
|---|---|---|
| 5 | 1.80 / 0.56 | 1.84 / 0.73 |
| 200 | 4.54 / 0.60 | 4.72 / 0.56 |
| 5,000 | 4.76 / 0.46 | 5.34 / 1.46 |
| 4,800 of 48 ecosystems | 27.2 / 0.52 | 30.2 / 1.00 |
| 5,000 most common names | 0.77 / 0.54 | 0.73 / 3.74 |

The CVEs selected were the same in every cell where both forms finished.

## Gotchas discovered

- **A condition that is fast in a rule can be slow in a digest.** With the ecosystems tested in an `EXISTS` per package, all rule statements were fast, but a digest over 200,000 CVEs with 200 items went from 4.7 s to 17 s of CPU time and one with 5,000 items ran past 90 s. DB-30 has the cause. `TestWatchlistPackage_CorpusSetJoinsMatchesByHash` fails on that form.
- **The planner's work counts for one candidate.** A join with `VALUES` for the two folding rules added 0.1 ms to every evaluation. `unnest` in the select list does not.
- **A rule statement's plan depends on the role.** Measure as the app role and as a superuser: the policy's own estimate can hide a bad one.
- **Measure under `PrepareRuleQueryTx`'s settings.** With PostgreSQL's default `jit = on`, a dry run over only 3,000 CVEs took 420 ms on average, against 19 ms with the setting that rule statements and digests use.

## Quality checks

- `go vet ./internal/... ./cmd/...`, `go build ./...` and `golangci-lint` on `./internal/alert/...`: clean.
- `go test ./internal/alert/dsl`; `./internal/alert -run '^(TestWatchlist|TestEcosystemMatch|TestPackageMatch)'`; `./internal/store -run '^(TestDigest|TestRecordActivationAlertEvents_MatchesPerEventPath|TestListAlertEvents)'`: pass.
- `TestWatchlistPackage_WorkDoesNotGrowWithItems` failed in all six cases before the change.
- Mutations of the condition were caught by the package watchlist tests: `org_id` left out of the item keys or of every read, deleted items, each of the two folding rules, letter case, only the first part of an ecosystem, the whole ecosystem left out, no name test, no test for package items, the lookup as a join. Two survive them: `OFFSET 0` (above), and looking up the empty part before the first colon, which finds nothing because the store refuses an item with an empty ecosystem. The bound on the ecosystem's length, the estimate, and the second key of an item that spells PyPI in other letter case each have a test.
- A one-off comparison on PostgreSQL 18 with 3,000 CVEs, 6,113 packages and 400 random lists of 21,538 items: 400 sets of one to four lists, 338 of them with matches, 204,816 matches. For each set the rule with no candidates, all, about a third and one, and the digest set, selected what the pairwise join selects.
- A second random comparison, with ecosystems and names of quotes, backslashes, braces, control and combining characters, letters with special case rules, empty parts and long texts: over 38 million pairs of a package and an item in databases with the libc, ICU, Turkish ICU and built-in locales, the rule, its `and` and `or` forms and the digest set selected what `WatchlistPackageMatchSQL` selects.
- With fresh, stale and no statistics, with custom and generic plans, and as the app role and a superuser, lists of 1 to 20,000 items took at most 0.8 s for 5,000 candidates and 4.8 s over the corpus.

## Not addressed

- **One candidate and a list of up to 20 package items takes 0.1 to 0.2 ms longer,** about 6 to 15%, for planning and for building the hash. With one item and a CVE of 120 packages it is 0.6 ms.
- **The name test gains nothing for a list of the most common names.** 5,000 of them take 3 to 4 s of CPU time over the whole corpus, and a digest over all 200,000 CVEs takes that long too, against 0.7 s before.
