# Design: versions on release lines that nobody assessed

Date: 2026-12-29. Status: measured and proposed, waiting for Sam's decisions (section 8). No production code exists. File references are to `main` at `efd82c5b`.

## 1. The problem and the proposal

`POST /check` and watchlist items with a version answer "not affected" for a version that lies outside every range of an advisory. Many advisories list ranges only for the release lines that were supported when they were written. Django 3.2.25 is cleared for 29 of the 43 Django CVEs of 2026, and 28 of those 29 say that older series were not evaluated.

The proposal has two steps, each its own pull request:

| Step | Rule | New data |
|---|---|---|
| 1. The advisory's text | The advisory says that other or unsupported versions were not assessed or may be affected, and none of its ranges touches the version's release line | None |
| 2. Support dates | The version's line was out of support when the advisory was published, and the next supported line is affected from its first release | Release lines and support dates of about 40 products, from endoflife.date |

Either rule turns "not affected" into `cannot_evaluate`, reason `version_not_assessed`. Neither can clear a version, or change an answer that is "affected".

Two other signals were measured and are not used: a CVE record's `defaultStatus`, and the shape of the ranges (section 3).

## 2. How it was measured

- **Data of 2026-12-29:** OSV's archives of ten language ecosystems (54,974 advisories without malware records), all 455,172 CVE Program records, and endoflife.date's 490 products.
- **Verdicts are the product's own.** The project's parsers read the data, its merge combined the sources of each CVE, and `check.Matches` decided. CVE records were included, so `Combine` applied.
- **Applications:** the packages of eight container images, a current and an old release each of NetBox (4.7.8, 3.2.9), the HAPI FHIR server (9.0.0, 6.0.1), Mastodon (5.0.4, 4.0.2) and Jellyfin (12.4, 10.8.13).
- **Sweep:** the last release of every line of 41 products that endoflife.date covers, 12,291 package versions.
- **Truth:** 147 answers were judged from source code at the release's tag against the fixing commit, by six AI agents that were not told which rule had selected an item. Seven verdicts were checked again and held. For Django 3.2, Debian's security tracker is the independent source: Debian ships 3.2.25.

**Not measured:**
- GHSA's own feed. Its reviewed advisories were read through OSV.
- NVD ranges, except for the estimate for CPE items in section 6, from the kept ingest of 2026-11-12.
- The API, the database and the evaluator. Phase 3 has to show that they agree.
- Versions above every range of an advisory. No rule here concerns them.
- How many of the versions that users really run are on old lines.

## 3. What each signal gives

**On the applications.** Counts are pairs of a package version and a CVE.

| Application | Affected today | Not affected today | Text | Dates | Either |
|---|---|---|---|---|---|
| NetBox 4.7.8 | 17 | 779 | 0 | 0 | 0 |
| HAPI 9.0.0 | 20 | 552 | 0 | 0 | 0 |
| Mastodon 5.0.4 | 2 | 556 | 0 | 0 | 0 |
| Jellyfin 12.4 | 0 | 7 | 0 | 0 | 0 |
| NetBox 3.2.9 | 213 | 313 | 31 | 52 | 53 |
| HAPI 6.0.1 | 545 | 374 | 0 | 6 | 6 |
| Mastodon 4.0.2 | 528 | 622 | 8 | 1 | 9 |
| Jellyfin 10.8.13 | 4 | 3 | 0 | 0 | 0 |

Applications on supported versions get no added answer. On old ones, both rules together add 68 answers to 1,290 that are already affected (5%). Text alone adds 39 (3%).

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

The random sample of 45 for the dates also held six versions that do not exist for the package named and one that could not be decided. They are left out. Apache Camel supplies 12 of its 29 affected answers. Airflow, whose lines go out of support as soon as the next one appears, has 4 of 10. For "undecided", Debian lists the CVE as open and has added no note.

**What this says about the four signals.**

1. **Text** is right by definition: the advisory itself says that nobody looked. The wording is concentrated. Django writes it since late 2025, Tomcat since 2023, Spring says in some advisories that older versions *are* affected, and about 25 single advisories say that earlier releases were not checked.
2. **`defaultStatus`** is not usable. Of the entries in 2026 records, 3.6% say `unknown`, and 1.4% of those with a package URL. Django's and Tomcat's records say `unaffected` where their own text says that older versions were not evaluated. The reason for ignoring the field (`dev/plans/2026-11-08-version-check-endpoint-design.md` section 4.3, CNA data never clears a version) still holds.
3. **Support dates** separate well when two conditions are joined: the line was out of support **at publication**, and the next supported line is affected from its first release. If the next supported line is not affected, the bug mostly came in later, as the control shows.
4. **The shape of the ranges** has no value. Its hits are affected as often as random answers without any signal, 34% against 32%.

**What stays wrong.** On the four old applications, 219 distinct pairs of package and CVE below or between an advisory's ranges carry no signal. About a third are cleared wrongly by the sample: roughly 70, and between 37 and 114 by its interval. The eight that were found are not about support. The advisory states a first affected version that is too high: axios 1.1.3 has the flaw of CVE-2026-67314, whose range starts at 1.15.2, and lodash 4.17.21 the one of CVE-2026-2950, which starts at 4.17.23. No rule about release lines finds these.

## 4. Step 1: the advisory's text

**The rule.** When an advisory would be "not affected", it becomes `cannot_evaluate`, reason `version_not_assessed`, if all of these hold:
- **A statement.** A live source's text says that other versions were not assessed or may be affected.
- **Not above.** The version lies below some range of the advisory.
- **Line not touched.** No bound of any range has the version's first two numbers. Tomcat 9.0.63 stays cleared for CVE-2023-42794, whose range starts at 9.0.70: the vendor looked at 9.0.
- **Two lines,** when the statement speaks only of unsupported versions: the ranges start on at least two lines. Otherwise nginx 1.30.5, the current stable release, would match CVE-2026-42530, which came in with 1.31. In the sweep this condition keeps 818 of 833 matches and drops all four on lines that were supported.

**The statements** are two kinds of sentence, found by a short list of patterns in one place in Go, bounded in length and run on text the merge already holds:

| Kind | Example |
|---|---|
| About any other version | "Earlier releases were not checked." |
| About unsupported versions | "Older, EOL versions may also be affected." |

A sentence that says "no other versions are affected" is excluded. The text is untrusted input. A wrong or hostile sentence can only add a `cannot_evaluate`. One known error is accepted, because no pattern can rule out its like: addressable's advisories say that earlier *TruffleRuby* versions were not tested, which says nothing about earlier versions of addressable. It matched in an earlier form of the patterns, and only the two-line condition keeps it out now. The patterns are measured again in phase 3.

**Where it is decided.** `decideAdvisory` (`internal/check/evaluate.go`), after `Combine`. `/check` and every watchlist path share it, so there is one implementation. Fix candidates do not change: a candidate is the bound of a range, so its line is touched.

**Where the statement comes from.** The merge, not the reader. No single stored text is enough: `cves.description_primary` prefers the CVE record, and of the Tomcat advisories in the sweep 11 carry the sentence only in GHSA's text and 8 only in the CVE record. So `resolve` reads the text of every live row of `cve_sources`, and stores the kind in a new column:

```sql
ALTER TABLE cves ADD COLUMN unassessed_versions text NULL; -- 'other', 'unsupported'; NULL: no statement
```

With both kinds present, `other` wins, because it has fewer conditions. The readers of package and CPE rows take the column where they take `cves.status` today. The watchlist reader (`internal/store/watchlist_versions.go`) does not join `cves` yet and has to.

**Re-evaluation.** The column joins `match_inputs_hash` (PLAN.md 5.3, match inputs outside the material hash) and is left out of the hash when NULL. So a changed statement re-evaluates the CVE, and the hashes of all other CVEs stay as they are. `material_hash` does not change, so no other rule fires.

**CVEs already stored** get the statement on their next merge. Every ingest of a source row runs the merge, also when the row is unchanged, so a full walk of the CVE Program, GHSA and OSV feeds fills the column. There are no installations with users, so no backfill job is proposed.

**Schema review:** no failures. `cves` is a global table and keeps no RLS; the existing grants cover a new column; no index is needed, because the column is only read by `cve_id`. The CHECK on the two values is added `NOT VALID` and then validated, so that adding it does not hold the table's lock for a scan.

## 5. Step 2: support dates

**The rule.** The same outcome and reason, if the version is not above every range and:
- the version's line is known and was out of support on the CVE's published date;
- no range touches the line;
- the next line above it that was supported on that date is affected, from its first release.

**The date that counts is the publication's, not today's.** An advisory published while Django 4.1 was supported did look at 4.1, and that stays true after 4.1 ends. So no answer changes because a day passes, and no scheduled re-evaluation is needed.

**The source.** endoflife.date, checked on 2026-12-29:

| Check | Result |
|---|---|
| Repository | Active, changed the same day, not archived, several regular contributors |
| Licence | MIT, for the site and for `release-data` |
| Known incidents | None found |
| API | v1.2.1, no key needed, described as beta: breaking changes can happen |
| Data quality | Maintained by volunteers, not by the vendors |
| Alternatives | OpenEoX, a vendor format, is a draft. The xeol scanner takes its data from endoflife.date |

Verdict of the `dependency-check` skill: needs discussion, because of the beta API and the volunteer data.

**Names have to be mapped by hand.** 303 of the 490 products carry package URLs, but only 5 for PyPI and 2 for RubyGems, and few name every package of a product. `rails` is listed and `actionpack` is not, `org.apache.tomcat/tomcat` and not `tomcat-embed-core`. The measurement used 50 mapping rules for 41 products, written for it.

**Recommendation: bundled data, not a feed.** A small file in the repository with the mapped products, their lines and dates, and the MIT notice. A script updates it, and a pull request shows what changed.
- A server needs no new outbound connection, and a change of the beta API breaks a script and no installation.
- A date that is wrong or missing shows up in review.
- A stale file only misses lines that ended since. Those answers stay as they are today.
- When a new release changes the file, the CVEs of the changed products are evaluated once more. This needs a small job, and is the largest part of this step.

A feed would be fresher by weeks, and costs an adapter, two tables, health checks and re-evaluation on every change.

## 6. Scope

| Case | In scope | Why |
|---|---|---|
| Packages of the language ecosystems | Yes | The problem was measured there |
| Products checked by CPE | Step 1 yes, step 2 no | See below |
| Linux distributions | No | A distribution assesses its own versions and often supports old ones. The statement of an upstream advisory for the same CVE must not reach a distribution's package, and a test must show it |
| Advisories without package ranges | No change | They already answer `cannot_evaluate` |

**CPE items.** The text rule, with all its conditions, applied to NVD's ranges of 2026-11-12, adds:

| Product | Current release | Old releases |
|---|---|---|
| nginx | 1.31.7: 0; 1.30.5: 0 | 1.28.3: 1; 1.26.3 and 1.18.0: 2 each |
| Tomcat | 11.0.30: 0; 9.0.120: 0 | 10.0.27: 30; 8.5.100: 11; 7.0.109: 27 |
| Django | 5.2.20: 0 | 3.2.25: 28 |
| OpenSSL, Node.js, PHP, PostgreSQL | 0 | 0 |

One detail needs care: the CPE lookup leaves out rows that lie wholly below the lowest version asked (`version.ProductRangeBelow`), and such a row can be the one that touches the version's line. CVEs with a statement must keep all their rows.

## 7. Noise and alerts

- **Alerts.** A versioned item matches when `/check` answers `cannot_evaluate`, as Sam decided for watchlists (`dev/plans/2026-12-28-watchlist-item-versions-design.md` section 9, decision A). With this design an application like NetBox 3.2.9 gets 31 more open alerts from step 1 and 22 more from step 2, beside about 220. They come at once when the CVEs are merged again, and close when the application moves to a supported version.
- **An item's status** changes from `not_affected` to `unresolved` when such an advisory is the only thing left.
- **The reason** is an API value. It goes into the OpenAPI document, the generated client, `cvert`, the MCP server, the SPA's types and texts, messages, `docs/agents.md` and `docs/client.md`.

## 8. Decisions for Sam

**A. Is this much noise acceptable?** Recommended: yes. None on the four applications with supported versions, and 3 to 5% more answers on old ones.

**B. Should such a match alert, like any other version that cannot be evaluated?** Recommended: yes. Otherwise alerts and `/check` disagree again, and Django 3.2.25 stays silent.

**C. Should step 2 be built, with endoflife.date as bundled data?** Recommended: yes, after step 1 and as its own pull request. It finds Django CVEs from before the warning existed, 16 of 17 of them real, and covers products that never write one, such as Camel. Against it: a new outside source, a list of products that someone has to maintain, and only 2 of 6 real among the other packages of the old applications.

## 9. Tests for step 1

Each is written first and seen to fail.
1. The Django case of CVE-2025-13473: 3.2.25 and 5.0.14 cannot be evaluated, 5.2.11 is not affected, 5.2.10 is affected.
2. **Supported versions stay clear:** a supported version outside every range is `not_affected`, with and without a statement, among them nginx 1.30.5 and Tomcat 9.0.63 from section 4.
3. The patterns, over real sentences that must and must not match.
4. The merge: a statement from each source alone, one source with several advisories, a withdrawn advisory, a CVE that moves to another ID, a statement that disappears.
5. **Agreement:** for one table of cases, `/check`, evaluation, dry run, look-back, digest, matched items and messages give one answer, through the API and the evaluator, with CVEs stored by the merge.
6. A changed statement alone re-evaluates the CVE and opens or closes the alert.
7. A distribution's package is not touched by an upstream statement.
8. A CPE item gives the same answer whatever other versions the request asks.
9. Cost of evaluation and digests against `main`.
