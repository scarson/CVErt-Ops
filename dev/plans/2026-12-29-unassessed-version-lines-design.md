# Design: versions on release lines that nobody assessed

Date: 2026-12-29. Status: approved by Sam on 2026-12-29 with all three recommendations (section 8). Built on 2026-12-29. See the implementation log entry [Release line assessment results](../implementation-log/2026-12-29T1028Z-release-line-assessment-results.md). File references are to `main` at `efd82c5b`.

## 1. The problem and the proposal

`POST /check` and watchlist items with a version answer "not affected" for a version that lies outside every range of an advisory. Many advisories list ranges only for the release lines that were supported when they were written. Django 3.2.25 is cleared for 29 of the 43 Django CVEs of 2026, and 28 of those 29 say that older series were not evaluated.

**Proposed now:** when an advisory's own text says that other or unsupported versions were not assessed or may be affected, a version on a release line that its ranges do not mention gets `cannot_evaluate`, reason `version_not_assessed`. The rule covers packages of the language ecosystems. It needs no new data source, never clears a version, and never changes an "affected".

**Measured and left for later:** support dates from endoflife.date (section 5) and items checked by CPE (section 6).

**Measured and not used:** a CVE record's `defaultStatus`, and the shape of the ranges (section 3).

## 2. How it was measured

- **Data of 2026-12-29:** OSV's archives of ten language ecosystems (54,974 advisories without malware records), all 455,172 CVE Program records, and endoflife.date's 490 products.
- **Verdicts are the product's own.** The project's parsers read the data, its merge combined the sources of each CVE, and `check.Matches` decided. CVE records were included, so `Combine` applied.
- **Applications:** the packages of eight container images, a current and an old release each of NetBox (4.7.8, 3.2.9), the HAPI FHIR server (9.0.0, 6.0.1), Mastodon (5.0.4, 4.0.2) and Jellyfin (12.4, 10.8.13).
- **Sweep:** the last release of every line of 41 products that endoflife.date covers, against CVEs since 2023. It counts a product's release and a CVE once, however many packages the product has.
- **Truth:** 147 answers were judged from source code at the release's tag against the fixing commit, by six AI agents that were not told which rule had selected an item. Seven verdicts were checked again and held. They say whether the code is vulnerable, not when the flaw came in. For Django 3.2, Debian's security tracker is the independent source: Debian ships 3.2.25.

**Not measured:**
- GHSA's own feed. Its reviewed advisories were read through OSV.
- The API, the database and the evaluator. The build has to show that they agree.
- Versions above every range of an advisory. No rule here concerns them.
- How many of the versions that users really run are on old lines.
- Deliveries. The counts below are CVEs that newly match, which is the most a rule on the whole application can add as open alerts.

## 3. What each signal gives

**On the applications.** Counts are distinct CVEs. A CVE matches a versioned watchlist item today when the answer is "affected" or "cannot evaluate".

| Application | Match today | Text adds | Dates add beyond text |
|---|---|---|---|
| NetBox 4.7.8 | 30 | 0 | 0 |
| HAPI 9.0.0 | 36 | 0 | 0 |
| Mastodon 5.0.4 | 7 | 0 | 0 |
| Jellyfin 12.4 | 1 | 0 | 0 |
| NetBox 3.2.9 | 220 | 31 (14%) | 22 |
| HAPI 6.0.1 | 357 | 0 | 6 |
| Mastodon 4.0.2 | 447 | 3 | 1 |
| Jellyfin 10.8.13 | 5 | 0 | 0 |

The additions are concentrated: 30 of NetBox's 31 are Django 4.0.7. An application on an old Django or Tomcat gets a visible number of new matches, and most others get none.

**How often the added answers are right.**

| Sample | Really affected | 95% interval |
|---|---|---|
| Text: Django 3.2, CVEs since 2024, by Debian | 22 of 30, 7 undecided, 1 not affected | |
| Text: Tomcat, random | 9 of 9 | 70 to 100% |
| Dates without text: Django 3.2, by Debian | 16 of 17 | 73 to 99% |
| Dates without text or Django: random over products and CVEs, newest unsupported line | 29 of 38 | 61 to 87% |
| Dates without text or Django, on the old applications: all | 2 of 6 | 10 to 70% |
| Control: line out of support, but the next supported line not affected | 2 of 13 | 4 to 42% |
| Shape of the ranges, on the old applications: all | 17 of 50 | 22 to 48% |
| No signal, on the old applications: random | 8 of 25 | 17 to 52% |

"Undecided" means that Debian lists the CVE as open and has added no note. Some items belong to two samples. The random sample for the dates began with 45 items: six named versions that do not exist for the package and one could not be decided. The dates sample on the old applications left out one undecided item. Apache Camel supplies 12 of the 29, and Airflow has 4 of 10, so the 29 of 38 does not carry over to other products.

**What this says.**

1. **Text** is the vendor's own statement that a version was not assessed. The wording is concentrated: Django writes it since late 2025, Tomcat since 2023, and single advisories of about 35 other projects say it in their own words.
2. **`defaultStatus`** is not usable. Of the entries in 2026 records, 3.6% say `unknown`, and 1.4% of those with a package URL. Django's and Tomcat's records say `unaffected` where their own text says that older versions were not evaluated. The reason for ignoring the field (`dev/plans/2026-11-08-version-check-endpoint-design.md` section 4.3, CNA data never clears a version) still holds.
3. **Support dates** find real cases without a statement, but how well depends on the product.
4. **The shape of the ranges** showed no advantage over answers without any signal: 34% against 32%, with wide intervals.

**What stays wrong.** On the four old applications, 219 distinct pairs of package and CVE below or between an advisory's ranges carry no signal. By the sample about a third are cleared wrongly: roughly 70, and between 37 and 114 by its interval. The eight that were found are not about support. The advisory states a first affected version that is too high: axios 1.1.3 has the flaw of CVE-2026-67314, whose range starts at 1.15.2, and lodash 4.17.21 the one of CVE-2026-2950, which starts at 4.17.23. No rule about release lines finds these.

## 4. The rule

An advisory that would be "not affected" for a package becomes `cannot_evaluate`, reason `version_not_assessed`, if all of these hold:

- **A statement** applies to the package (see below).
- **Not above.** The version lies below some range of the advisory, by the ecosystem's own order.
- **Line not mentioned.** No bound of any range is on the version's release line. Tomcat 9.0.63 stays cleared for CVE-2023-42794, whose range starts at 9.0.70: the vendor looked at 9.0.
- **Two lines,** when the statement speaks only of unsupported versions: the ranges start on at least two release lines. A single starting line often means that the flaw is new there.

**What the two-line condition costs.** It stands in for support dates. In the sweep it keeps 818 of 833 matches. The 15 it drops come from two Tomcat CVEs whose package ranges are incomplete: four on supported releases, which would be false, and eleven on unsupported ones, which stay cleared. Over all advisories with such a statement, three packages have one starting line and no range from zero: one of the Tomcat cases, one Liferay CVE, and a sentence that is not about the package. So today it loses two CVEs. A vendor that supports a single line and writes such a sentence would be missed until support dates exist.

**Versions between two ranges** are included. They are 77 of the 818 matches, 48 of them Tomcat 10.0, which ended before the fixes in 9.0 and 10.1 were made.

**Which bounds count.** Every bound of the package's ranges, from all advisories of the CVE together. GIT rows and a start of `0` name no line, and CNA bounds do not count. This leaves three small gaps, in which a version stays cleared as it is today:
- A range that ends before 2.0.0 usually names the release with the fix, and then 2.0.8 has it. But GHSA also writes `< 2.0.0` when there is no fix, and the stored row does not show which. No match in the measured data hangs on such a bound.
- A second advisory for the same CVE can name a single version on a line that the first one says was not checked.
- A second starting line that only the CNA names does not count towards the two lines. This is the case of the incomplete Tomcat ranges above.

**The release line** is one new operation in `internal/version`, tested by ecosystem: the epoch and the first two numbers, after a leading `v`; a missing second number is 0, so `2` and `2.0` are one line; pre-release parts, build parts, Go pseudo-version suffixes and further numbers do not matter. A version without a leading number has no line, and the rule does not apply to it. Order is never taken from this operation.

**The statements** are found by a short list of patterns in one place in Go, bounded in length:

| Kind | Example |
|---|---|
| About any other version | "Earlier releases were not checked." |
| About unsupported versions | "Older, EOL versions may also be affected." |

A sentence that says "no other versions are affected" is excluded. The text is untrusted input: a wrong or hostile sentence can only add a `cannot_evaluate`. The implementation excludes the standalone sentence about untested TruffleRuby versions in addressable advisories. It refers to the Ruby runtime. Another warning in the same advisory still counts.

A supported version can match when the statement is about *any* other version. That is right: the vendor says that it did not look at it.

**Which packages a statement applies to.**
- A GHSA or OSV advisory's text applies to the packages that this advisory lists.
- The text of the CVE record and of NVD names no package row. It applies only when one live GHSA or OSV advisory lists all language packages of the CVE, so that a statement about one project cannot reach another. Ten CVEs, all of Tomcat, carry the statement only there, and all ten meet this condition.
- A Linux distribution's packages never get a statement, and a distribution's advisory gives none to other packages. A distribution assesses its own versions and often supports old ones.
- Texts of other feeds (KEV, Red Hat, MSRC) are not read.

Of the 229 advisories with a statement in their own text, 46 list several packages, and in all of them these belong to one project.

**Storage.** The merge reads the text of every live row of `cve_sources` before it combines the rows of one source, because that step keeps one description per source. It marks the packages after the union of ranges:

```sql
ALTER TABLE cve_affected_packages ADD COLUMN unassessed_versions text NULL; -- 'other', 'unsupported'; NULL: no statement
```

All rows of a package in a CVE carry the same value, and `other` wins over `unsupported`, because it has fewer conditions. The readers for `/check` and for watchlists already read these rows. Schema review: no failures. The table is global and keeps no RLS, the existing grants cover the column, and no index is needed. The CHECK on the two values is added `NOT VALID` and then validated.

**Where it is decided.** `decideAdvisory` (`internal/check/evaluate.go`), after `Combine`, for `/check` and every watchlist path. For the same version and the same stored rows they give the same answer. What stays different is what each path selects: `/check` refuses oversized items, digests list CVEs that changed materially, and look-back reads a window of publication dates.

**Fixes.** `fixed_version` can come from CNA data, and then lie on a line that the ranges do not mention. A candidate for which this rule would answer `version_not_assessed` is refused in `PickFix` (`internal/check/fix.go`), so the product never recommends a version that this rule calls not assessed.

**Re-evaluation.** The marked packages join `match_inputs_hash` (PLAN.md 5.3, match inputs outside the material hash) and are left out of it when there are none. A changed statement re-evaluates its CVE, and other CVEs keep their hashes. `material_hash` does not change, so no other rule fires.

**CVEs already stored.** Feeds walk incrementally and do not come back to them. A job recomputes the CVEs that have language packages from the stored source rows, without downloading anything, in resumable slices like the search index rebuild (`internal/merge/reindex.go`). It runs once after the upgrade, and again when a release changes the patterns or the rule. Until it has finished, a CVE answers as it does today. Requirements:
- It writes only the marks, `match_inputs_hash` and `date_match_inputs_changed`. A full merge would also bring old material hashes up to date, and rules that already fired could fire again.
- It takes the merge's lock for each CVE and commits soon after it stamps the date. The evaluator looks back only two minutes (`cursorRescanWindow`), so a stamp that becomes visible later is missed.
- Its progress belongs to one revision of the patterns and the rule. A new revision starts from the first CVE, and a CVE that failed is tried again.
- All `serve` and `worker` processes are stopped before the upgrade, as for migration 83 (`docs/deployment/upgrading.md`). An older worker would write packages without marks.

**Completeness.** `data_complete` for a package requires GHSA, OSV and NVD, not the CVE Program feed. This stays as it is. For the ten CVEs whose statement is only in the CVE record, NVD's description has the same sentence (checked on 2026-12-29). Nothing guarantees that for a future CVE, so a missing statement with complete data remains possible.

## 5. Later: support dates

The rule that was measured: the version's line was out of support when the CVE was published, no range mentions the line, and the next supported line is affected from its first release. It finds Django CVEs from before the statement existed, and products that never write one, such as Camel.

**Recommendation: not now.** Text covers the case that started this work. Beyond it, dates would add 22 CVEs on NetBox 3.2.9, all Django, and 7 on the other applications, of which 2 of 6 were real. These points are open:

- **The date.** The stored publication date is the earliest over all sources, and KEV supplies the day it added the CVE. The rule needs the date of the advisory that gave the ranges.
- **Changed dates.** A corrected date can add and remove matches. The CVEs of the old and the new mapping have to be marked for evaluation, and all processes have to use one version of the data.
- **Names.** endoflife.date carries package URLs for 303 of 490 products, but only 5 for PyPI and 2 for RubyGems. The measurement needed 50 mapping rules, written by hand, for 41 products. Someone has to maintain them.
- **Evidence** for more products, with versions that exist.

**The source** is usable in principle: active, MIT, no known incidents. Its API is described as beta and its data comes from volunteers, so the `dependency-check` skill's verdict is "needs discussion". OpenEoX, a vendor format, is a draft. If this is built, the data should be a reviewed file in the repository and not a feed, so that a server needs no new outbound connection.

## 6. Later: items checked by CPE

`/check` accepts a CPE, and has the same problem there. The text rule applied to NVD's ranges of 2026-11-12 would add 28 CVEs for Django 3.2.25, 30, 11 and 27 for Tomcat 10.0.27, 8.5.100 and 7.0.109, one or two for old nginx releases, and none for the current releases of these or for OpenSSL, Node.js, PHP and PostgreSQL.

**Recommendation: its own pull request, after this one.** Watchlists do not accept a CPE with a version, so no alert is concerned. Two things need their own design:
- A CVE's CPE rows often name several products, such as a library and the distributions that ship it, and the text does not say which it means.
- The lookup leaves out rows below the lowest version asked (`version.ProductRangeBelow`), and such a row can be the one that mentions the version's line.

Until then the two ways to ask about Django 3.2.25 give different answers, and `docs/agents.md` has to say so.

## 7. Noise and alerts

- **Alerts.** A versioned item matches when the answer is `cannot_evaluate`, as decided for watchlists (`dev/plans/2026-12-28-watchlist-item-versions-design.md` section 9, decision A). A rule that watches all of NetBox 3.2.9 gets up to 31 new open alerts, beside 220, at once after the upgrade. This is the measured number of newly matching CVEs, not a limit for every installation. A CVE that is evaluated again can also match an item that was added to a watchlist since its last evaluation, as on any change. An alert closes when no item matches the CVE any more, for example after a move to a supported version.
- **An item's status** changes from `not_affected` to `unresolved` when such an advisory is the only thing left.
- **The reason** is an API value. It goes into the OpenAPI document, the generated client, `cvert`, the MCP server, the SPA's types and texts, messages, `docs/agents.md` and `docs/client.md`.

## 8. Decisions

**A. Should these versions alert, at this volume?** Recommended: yes. No new match on the four applications with supported versions, and 0, 0, 3 and 31 new CVEs on the four old ones. In the sweep, all 818 matches are on lines that were out of support when the CVE was published. A false alert on a supported version stays possible: when a vendor writes such a sentence and does not mention a supported line because it is not affected, that line matches. Without alerts, `/check` and watchlists disagree, and Django 3.2.25 stays silent.

**B. Leave support dates out for now?** Recommended: yes, for the reasons in section 5. The cost: Django CVEs from before the statement existed, and products that never write one, stay cleared.

**C. Leave CPE items for a second pull request?** Recommended: yes, for the reasons in section 6. The cost: `/check` by CPE keeps clearing Django 3.2.25 until then.

Sam approved A, B and C as recommended on 2026-12-29.

## 9. Tests

Each is written first and seen to fail.
1. CVE-2025-13473 of Django: 3.2.25 and 5.0.14 cannot be evaluated, 5.2.11 is not affected, 5.2.10 is affected.
2. **Supported versions stay clear:** a supported version outside every range is `not_affected` when there is no statement, when the statement is about unsupported versions and the ranges start on one line, and when a range mentions its line (Tomcat 9.0.63, section 4).
3. The release line of a version, by ecosystem, with epochs, pre-releases, pseudo-versions, four-part and one-part versions.
4. The patterns, over real sentences that must and must not match.
5. The merge: a statement from each source alone, one source with several advisories, a withdrawn advisory, a CVE that moves to another ID, a statement that disappears.
6. **The right package:** two packages of one CVE with a statement for one of them; a statement in the CVE record of a CVE with two unrelated packages; a distribution's package beside an upstream statement; an upstream package beside a distribution's statement; the Drupal and Packagist spellings of one package.
7. A fix candidate from CNA data on a line that was not assessed is not offered.
8. **Agreement:** for one table of cases, `/check`, evaluation, dry run, look-back, digest, matched items and messages give one answer, through the API and the evaluator, with CVEs stored by the merge.
9. A changed statement alone re-evaluates the CVE and opens or closes the alert.
10. The recompute job: resumes after a stop, starts again for a new revision, tries failed CVEs again, leaves `material_hash` alone, and re-evaluates only CVEs whose statement changed.
11. Cost of evaluation and digests against `main`.

## 10. Review points accepted as limits

Two independent reviews led to the narrower scope above and to the requirements for the recompute job. Three of their points are accepted as limits and not solved, because they concern no measured case:

- **Completeness does not include the CVE Program feed** (section 4). This has to be asked again for CPE items.
- **An exclusive end does not prove that its line was assessed** (section 4). Leaving such ends out would make every release of a line that begins with the fix uncertain.
- **Ranges are combined over all advisories of a CVE** (section 4), so the evidence of the advisory with the statement is not kept apart.
