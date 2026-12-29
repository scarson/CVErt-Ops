# Design and plan: versions on watchlist items, first slice

Date: 2026-12-28. Status: approved by Sam and built on 2026-12-28. Results: `dev/implementation-log/`, entry "Versions on watchlist items". Scope: `dev/deferred-features.md` section 20 (versions on watchlist items). File references are to `main` at `d65f97ee`.

## 1. Summary

| Topic | Decision |
|---|---|
| Item | Package items get an optional `version`. A request can send `purl` in place of ecosystem, name and version. |
| Meaning | An item with a version matches a CVE unless `POST /check` would call that CVE not affected for it. An item without one matches as today. |
| Who decides | SQL selects candidates, Go decides, through one function that all five places call |
| Refused with 422 | A version on a CPE or CVE item, on a Linux distribution package, and on an ecosystem whose versions CVErt Ops cannot compare |
| List changes | Adding or removing an item with a version has the affected CVEs evaluated on the next batch or EPSS run |
| Delivery | One pull request, whose last code commits make the API accept a version |

Section 9 holds the decisions Sam made.

## 2. What was checked first

The leads in section 20 of `dev/deferred-features.md` hold on current `main`. Reading and running the code added these points.

**The check reads a source that watchlists do not.** `POST /check` also looks a package up by the CNA's package URL (`cve_cna_affected.package_key`). Watchlist matching reads only `cve_affected_packages`. The test corpus has an example, run on 2026-12-28: CVE-2026-107832 names `npm/fastify` only through its CNA.
- A `fastify` watchlist item matches 0 CVEs today.
- The check lists the CVE for `fastify` at 1.0.0, 5.0.0, 5.7.2 and 99.0.0, each time as cannot evaluate (`cna_cannot_clear`).

So filtering today's candidates by version cannot equal the check. Items with a version need the CNA lookup too. It also means that an upgrade does not close an alert for such a CVE: CNA data never clears a version (`internal/check/combine.go`). The alert closes when an advisory with package ranges arrives, or when the item is removed.

**Drupal.** The check reads `Packagist` and Drupal's own repository together, whichever the item names (`ecosystem.ReleaseStreams`). A watchlist item for Drupal's repository does not cover `Packagist` rows. Items with a version follow the check.

**Real numbers for Mastodon 4.0.2.** Its `Gemfile.lock` and `yarn.lock` were compared with OSV's RubyGems and npm archives of 2026-12-28, through the OSV adapter's parser and `check.Evaluate`. There was no database and no NVD, GHSA or CNA data.

| | RubyGems | npm |
|---|---|---|
| Components | 293 | 1,629 |
| Names locked at several versions | 0 | 227 |
| Advisories that name a listed package | 491 | 508 |
| Affected | 212 | 251 |
| Cannot evaluate only | 0 | 0 |
| Time to decide all of them | 13 ms | 58 ms |

So a version removes about half of the matches, two versions of one package are common on npm, and comparing versions is cheap. With package ranges, "cannot evaluate" did not occur. It comes from CNA-only records, which this comparison did not have.

## 3. Data

Migration 000083, or the next free number, `migrate:no-transaction`:
- `watchlist_items.version text NULL`, 1 to 256 characters (`internal/version`'s limit), with a CHECK that only package items have one.
- A unique index on `(watchlist_id, ecosystem, package_name, version) NULLS NOT DISTINCT`, for live package items, replaces `watchlist_items_pkg_uq`. `NULLS NOT DISTINCT` keeps one item without a version per package. The largest key is about 2,300 bytes, under the btree limit (implementation-pitfalls.md DB-26, unbounded feed text in a btree).
- A partial index on `GREATEST(created_at, deleted_at)` for package items with a version, as `watchlist_items_cve_changed_idx` does for CVE items.
- Down: delete the items with a version, then restore the old index and drop the column. Without the delete, two versions of one package would stop the old index from being built. Migration 000052 does the same for CVE items.

Schema review: no new table, so RLS, grants and retention stay as they are. Retention keeps removed items for at least 7 days, longer than the evaluators hold their cursors.

The version joins `watchlistItemIdentity`, so a whole-list replace treats a changed version as one item removed and one added. It is compared as text: `1.0` and `1.0.0` are two items, which does no harm.

## 4. API, CLI and MCP

- `version` and `purl` on the item body of `POST .../items` and `PUT .../items`. `version` on listed items and on an event's `matched_watchlist_items`.
- `purl` excludes `ecosystem`, `package_name` and `version`, must hold a version, and is parsed by `check.ParseItem`, so it gets the check's refusals. The server stores the parts, not the URL.
- Accepted ecosystems: those `internal/version` compares and that are not distributions, which are npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Hex, Pub, and Packagist with Drupal's repository. On any other, such as Julia or GitHub Actions, a version would change nothing, so it is refused as on a distribution.
- A version the ecosystem's order cannot read is accepted, and every CVE of the package is then "cannot evaluate". Refusing it would reject a whole list for one odd entry of a lockfile.
- The generated client, `internal/apiclient/watchlistitem`, the `cvert` CLI and the MCP write tools take the same fields. The SPA gets its regenerated types and nothing else, so until its own slice it shows two versions of a package as two equal rows.

## 5. Deciding

**The verdict.** `internal/check` exports one function that takes a package, a version and one CVE's package and CNA rows and returns the outcome. `evaluateAdvisory` calls it too, so there is one implementation, with its limit of 1,000 ranges per advisory.

**The shared reader.** One function takes a transaction, an org, watchlist IDs and CVE IDs. It returns, per CVE, the items with a version that match and each one's verdict. It reads only those CVEs' rows for listed names, never the whole-request read of the check. It runs in the caller's transaction, so the check of a match as its event is written (implementation-pitfalls.md NOTIFY-31, writes from an earlier reading) applies the version without further work.

**The candidate query.** `watchlistExpr` keeps today's conditions for items without a version. For items with one it selects by name, and by CNA package key. A selected column says whether the rule's lists hold any version. If they do, a second statement finds the candidates that no other item matches, and those go to the shared reader. A list with no versions pays one existence test per statement.

| Place | Change |
|---|---|
| Alert evaluation | `matchCandidates` drops the CVEs the reader does not confirm. The realtime, batch, EPSS and activation paths and the check at the write all go through it. |
| Dry run and look-back | The same step after the candidate query |
| Digest | The statement sorts, counts and stops at 500 rows, so the version must be decided before it. A first statement finds the changed CVEs that match only through items with a version. The reader decides, and the digest statement takes the confirmed IDs as a parameter. |
| Matched items on an event | SQL lists the matching items without a version. The reader adds those with one, for the page's CVEs in one call. |

**Where a CVE's rows are needed.** The reader takes the CVEs' package rows and CNA rows for listed names in two statements, then the items those name, and hands them to `check.Matches`, which shares `decideAdvisory` with the endpoint.

**The dry run's cap.** The 5,000 cap goes on counting candidates before the version decision, and a result over it stays `partial` with no matches. Regex conditions behave this way already, and evaluation never reaches the cap, because it works in chunks. All of Mastodon has about 1,000 candidates. The field descriptions will say that the cap counts CVEs before versions are compared.

## 6. When a list changes

`getWatchlistCVEChangesSince` also returns, for items with a version added or removed since the cursor:
- the CVEs that an added item matches, by the shared reader;
- the CVEs that name the changed package and have an open event of the rule.

The second part closes alerts after an upgrade. It is limited to open events on purpose: replacing `lodash 4.17.20` by `lodash` with no version must not alert on the whole history of the package, which items without a version avoid today.

Replacing `lodash` by `lodash 4.17.21` closes the alerts that do not apply to that version. Putting an old version back reopens its events, by the existing rule for resolved events. An EPSS-only rule sees a change on its next daily run, as with CVE items.

## 7. Tests

Each is written first and seen to fail.
1. **Agreement with the check:** for real packages at real versions, through the API and the evaluator, the open alerts equal the affected and cannot-evaluate answers of `POST /check`, CVE by CVE. On `testutil.SeedCorpus` in CI. For Mastodon 4.0.2, on OSV's archives, which this environment can download, outside CI. The check lists at most 100 advisories per item, so the test asserts that no answer is truncated.
2. **Five places:** one table of cases, among them two versions of one package, a list with and without a version, CNA-only, Drupal, a regex condition and `or` logic, run through evaluation, dry run, look-back, digest and matched items.
3. **List changes:** upgrade closes, downgrade reopens, removing a version from an item does not flood, and the same during activation.
4. **Concurrency:** a version removed between the read and the write records nothing.
5. **Refusals** through the API, CLI and MCP.
6. **No version:** the existing watchlist tests pass unchanged.

**Cost**, against `main`: one CVE, 5,000 CVEs and the largest corpus built here, with lists of 0, 100, 2,000 and 10,000 items, for evaluation, digest and event listing. Plans are checked for the misestimates of implementation-pitfalls.md DB-27 (rule predicate shape) and DB-30 (planner expects one row from a list).

## 8. Order of work

1. Migration, store fields, identity, replace and conflict errors
2. The verdict function in `internal/check`, with `evaluateAdvisory` on top of it
3. The shared reader and the candidate query
4. Evaluation, dry run and look-back
5. Digest, then matched items
6. List changes
7. API, generated client, CLI, MCP. Until here nothing can store a version except a test.
8. Agreement and cost measurements, PLAN.md 9.1, 9.2, 10.3, 12.1, 16 and Appendix A, section 20 of `dev/deferred-features.md`, log entry
9. Full suite and lint, before the pull request leaves draft

## 9. Decisions

Sam answered yes to all three on 2026-12-28.

**A. Should a version that cannot be evaluated alert?** Yes, and the event's matched item says `cannot_evaluate` with the reason. PLAN.md 9.2 forbids treating it as not affected. Two costs: notification messages cannot say it in this slice, because message content is out of scope, and an alert known only from a CNA record stays open after an upgrade (section 2).

**B. Should filling a list that a rule already uses alert on vulnerabilities already there?** Yes, for items with a version, as CVE items do. For Mastodon that is about 460 alerts at once, which the channel's debounce window groups into fewer messages. Whoever wants a silent start fills the list first and creates the rule after it, which already works.

**C. Should an item with a version match CVEs known only from a CNA package URL?** Yes, since the result cannot equal the check otherwise. The consequence is odd: `fastify 5.0.0` then matches a CVE that plain `fastify` misses. Plain items stay as they are in this slice, and the gap is recorded as a separate defect to fix.
