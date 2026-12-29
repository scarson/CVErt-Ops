# Release line assessment results

The [post-review replay](2026-12-29T1158Z-assessment-astra-review.md) gives the final counts and the timing comparison against main at `2eb351bd`. This entry records the initial comparison.

## What was done

Replayed the design's application, Django and product samples through the feed parsers, merge, PostgreSQL 18, versioned watchlists and check evaluator. The sample contained 4,446 distinct CVEs, 5,418 OSV advisories and 4,438 CVE Program records. The replay used the archived candidates from 2026-12-29. It did not redownload the feeds, repeat the manual judgments, or add a separate GHSA feed.

| Application | Release | Matches on main | Matches on this branch | Added |
|---|---|---:|---:|---:|
| NetBox | 4.7.8 | 30 | 30 | 0 |
| HAPI | 9.0.0 | 36 | 36 | 0 |
| Mastodon | 5.0.4 | 7 | 7 | 0 |
| Jellyfin | 12.4 | 1 | 1 | 0 |
| NetBox | 3.2.9 | 220 | 251 | 31 |
| HAPI | 6.0.1 | 357 | 357 | 0 |
| Mastodon | 4.0.2 | 447 | 450 | 3 |
| Jellyfin | 10.8.13 | 5 | 5 | 0 |

For each release the open alerts and digest listed the same CVEs. No matching CVE dropped out. Of the 43 Django advisories published in 2026, 3.2.25 kept 14 affected verdicts and went from 29 clear to 28 unassessed and one clear. Across all years in the replay, checks and open alerts agreed on 49 matching Django CVEs, up from 19.

The 41-product sweep added 818 distinct release/CVE pairs, 77 between ranges. Counting separately for each package gives 1,111 additions. These counts agree with the [design](../plans/2026-12-29-unassessed-version-lines-design.md).

## Decisions

The first replay added a fourth Mastodon CVE. In six addressable advisories a standalone sentence concerned testing the Ruby runtime. Ignoring just that sentence removed the extra match without losing the other warnings. The tests keep a separate warning in the same advisory effective.

The design estimates about 70 wrong clearances among 219 package/CVE pairs with no signal on the older applications (interval 37 to 114). This replay measures which decisions moved. It provides no additional ground truth for those pairs. Support dates and CPE matching remain separate work.

## Quality checks

Two consecutive runs used separate databases and the same inputs with `GOMAXPROCS=4`. The baseline was `main` at `e74da6cc`. Each run opened alerts, then repeated batch evaluation and digest reads. The repeat figures are medians of 11 rounds after two warmups.

| Work across eight watchlists | Main | Branch |
|---|---:|---:|
| First evaluation, including opening events | 32.65 s | 33.55 s |
| Repeat evaluation of eight rules | 1.465 s | 1.415 s |
| Eight digest reads combined | 464.5 ms | 431.2 ms |

The first evaluation opened 34 more events. Repeat work showed no slowdown in this comparison. A single pair of runs cannot establish a speedup. Runs that overlapped Windows paging failures were excluded from the timing comparison.
