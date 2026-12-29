# Watchlist items without a version match a CNA's package URL

## What was built

A package item without a version missed a CVE whose only link to the package is the package URL in its CVE record. The version check and items with a version found it. All three now read `cve_cna_affected.package_key` (PLAN.md §9.2).

- Rule evaluation and dry runs: `plainWatchlistExpr`.
- Digests: `dsl.WatchlistCVESetSQL`.
- The matched items of an event: `dsl.WatchlistPackageKeyMatchSQL`. The matched items of an event leave out a rejected or withdrawn CVE now, whatever the item. Before, items without a version were still listed for it, though the rule no longer matched.

## Decisions

- **The same SQL as for items with a version.** `packageKeyMatchSQL` and `packageKeyCVEsSQL` take the items to read, so both kinds of item compare keys in one way.
- **Keys are compared exactly.** The API stores an ecosystem in its canonical spelling, as the key has it. An item stored earlier as `pypi` still matches packages in either case, and no key.
- **A CNA entry counts whatever its status says**, as with `affected.cpe_product`. An item without a version stands for every version.
- **No burst of alerts.** A CVE already in the corpus alerts for such an item when it next changes, as for any item without a version.
- **`affected.package` conditions are unchanged** (`dev/deferred-features.md` §21).

## Measurements

300,000 CVEs, 900,000 package rows and 500,000 CNA rows, a fifth of them with a key, best of three, before and after:

| Statement | 200 items | 5,000 items |
|---|---|---|
| Rule, 1 candidate | 2.6 ms, 2.7 ms | 5.6 ms, 6.5 ms |
| Rule, 5,000 candidates | 54 ms, 67 ms | 56 ms, 73 ms |
| Rule, whole corpus | 335 ms, 379 ms | 502 ms, 600 ms |
| Digest, whole corpus | 421 ms, 466 ms | 613 ms, 713 ms |

## Quality checks

The written-out definition of a match in the tests got the package key first, and the rule, digest, dry run and event tests failed until the code followed. Targeted tests of `internal/alert`, `internal/alert/dsl` and `internal/store` pass, and so does `golangci-lint`. The full suite runs in CI.
