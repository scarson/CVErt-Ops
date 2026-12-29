# Review of unassessed package versions

## What was done

Three Astra review rounds covered PR 652 against the approved design and main at `2eb351bd`. The first two reviewed the full diff. The last checked the fixes and remaining regressions. The original [sample and replay method](2026-12-29T1028Z-release-line-assessment-results.md) apply here.

## Decisions

| Round | Verified finding | Resolution |
|---|---|---|
| 1 | Rollback kept the hash of removed statements, so re-upgrade could miss a batch evaluation. | Invalidate the hash and date the change only for marked CVEs. The PostgreSQL test observes both transitions. |
| 1 | Version numbers and soft wraps interrupted warnings or reversed a negation. | Keep periods inside version numbers and soft wraps inside sentences. Separate paragraphs. |
| 1 | Job retention can remove the last dead job and its cursor. | The recovery SQL starts at the beginning if no row remains. It resumes a retained dead job and prevents duplicate work. |
| 1 | The first measurement predated the alert work in `020f438d`. | Repeat the comparison against the merged base. |
| 2 | A language package without a version comparator could be omitted from the coverage test. | Count it for coverage while limiting marks to comparable packages. |
| 2 | Whitespace could change the support classification or defeat the runtime exclusion. Examples containing e.g. or i.e. could interrupt a warning. | Normalize whitespace within each sentence and protect the abbreviations. |
| 3 | A later clause could turn an exclusion into a warning about the excluded versions. | Evaluate possible impact separately on either side of an explicit exclusion. |

All findings were accepted. No finding was rejected. CPE matching, support calendars and the documented limits of combined package ranges remain outside this change.

## Replay results

Across 41 products the final count was **822 release/CVE pairs**, 1,122 by package and 78 between ranges. The design sample had 818, 1,111 and 77 respectively. The archived sample classified 821 of the 822 as out of support at publication.

- Eight additions came from a wrapped Tomcat warning in CVE-2024-56337. Seven were on lines the archived sample classified as out of support at publication. The eighth, Tomcat 9.0.125, is a likely false alert. The Catalina package lists starts on 10.1 and 11.0 only. The embedded core package lists a 9.0 range ending at 9.0.98 and the CVE record gives 9.0.97 as the last affected 9.0 release. Under the approved rule, neither the other package nor the CNA supplies a bound for Catalina.
- Four Mautic matches for CVE-2021-27916 dropped out. The phrase about versions prior to the patch describes a bound. The same distinction and the negation checks removed 42 spurious matches seen during the intermediate replay.
- Current NetBox, HAPI, Mastodon and Jellyfin gained no alerts. The older releases gained 31, 0, 3 and 0 respectively. Each release's alert IDs matched its digest. For Django 3.2.25 the 43 advisories published in 2026 gave 14 affected, 28 unassessed and one clear. Across years the 49 matching CVEs agreed between checks and alerts.

## Quality checks

Each functional finding had a failing regression test before the fix. The documented recovery query ran against PostgreSQL. The paired replay used separate databases with the same archived input. The timed branch was `da53752c`. A separate comparison verified the same counts after the last clause fix at `1fd133ac`.

| Eight watchlists | Main at 2eb351bd | PR |
|---|---:|---:|
| First batch including event creation | 24.133 s | 20.848 s |
| Median repeat batch | 1.639 s | 1.464 s |
| Median combined digest reads | 531.4 ms | 455.5 ms |

Repeat figures use 11 rounds after two warmups. The comparison showed no slowdown. One pair of runs cannot establish a speedup.
