# Watchlist version measurements after the reviews

## What was measured

The figures in the entry "Versions on watchlist items" are from the first slice before its reviews. These are from `main` at `fee9fa58`, which has the review fixes, matched packages in messages, and items without a version that match a CNA's package URL. No code changed for them.

The corpus was built again in the same way from the same archives: 88,060 CVEs from OSV's archives of eight language ecosystems (without malware records) and the CVE Program's records, all 6,947 with a package URL among them. Not in it: NVD, GHSA's own feed, EPSS, KEV and distribution data. The programs were one-off ones, not tests in the repository.

## Mastodon 4.0.2

1,922 components from its `Gemfile.lock` and `yarn.lock`, alerts compared with `check.Evaluate` CVE by CVE. The results are those of the first slice.

| Step | The check lists | Affected | Cannot evaluate only | Open alerts | Missing or extra |
|---|---|---|---|---|---|
| List filled | 502 | 491 | 11 | 502 | 0 |
| Every gem past its fixes | 290 | 275 | 15 | 290 | 0 |
| Old versions back | 502 | 491 | 11 | 502 | 0 |

Every "cannot evaluate" was `cna_cannot_clear`. The dry run gave 502 of 1,025 candidates and the digest 502. Filling the list took 11.5 s of evaluation, the upgrade 3.4 s and the downgrade 4.8 s.

## Cost

"Before" is `d65f97ee`, the commit on `main` before versions, on the same database and schema. The two programs ran in turn, twice each, with nothing else running, on 4 cores shared with the database. Each figure is the mean of the two runs' medians. "5,000 CVEs" is a batch run whose events are already open.

| Items | Code | One CVE, matching | One CVE, not matching | 5,000 CVEs | Dry run | Digest over the corpus | List 100 events with their rule |
|---|---|---|---|---|---|---|---|
| 100 | before | 7 ms | 5 ms | 89 ms | 108 ms | 220 ms | 14 ms |
| 100 | no versions | 8 ms | 6 ms | 121 ms | 106 ms | 191 ms | 16 ms |
| 100 | versions | 11 ms | 6 ms | 128 ms | 79 ms | 159 ms | 7 ms |
| 2,000 | before | 11 ms | 9 ms | 120 ms | 141 ms | 233 ms | 0.9 s |
| 2,000 | no versions | 12 ms | 10 ms | 116 ms | 155 ms | 261 ms | 0.8 s |
| 2,000 | versions | 18 ms | 9 ms | 147 ms | 89 ms | 441 ms | 42 ms |
| 10,000 | before | 21 ms | 21 ms | 134 ms | 240 ms | 409 ms | 2.3 s |
| 10,000 | no versions | 23 ms | 23 ms | 134 ms | 292 ms | 437 ms | 2.5 s |
| 10,000 | versions | 43 ms | 47 ms | 272 ms | 146 ms | 1.7 s | 148 ms |

The absolute times are lower than in the first entry for the code before versions too, so compare rows within one table only. The dry runs at 2,000 and 10,000 items passed the candidate cap and were partial. Items without a version now find more CVEs, those that only a CNA's package URL names: 29,926 instead of 27,905 in the digest at 10,000 items.

## What it shows

- Lists without versions cost about what they did before.
- At 10,000 items, versions double the evaluation of one CVE and of a batch, and make a digest over the whole corpus four times as long.
- **Recording a new alert depends on the size of the list**, because the write judges the match again. A batch of 5,000 CVEs with new alerts, divided by the alerts it recorded:

| Items | Code | Batch | Alerts | Per alert |
|---|---|---|---|---|
| 2,000 | no versions | 4.8 s | 404 | 12 ms |
| 2,000 | versions | 5.0 s | 185 | 27 ms |
| 10,000 | no versions | 40 s | 1,714 | 23 ms |
| 10,000 | versions | 54 s | 765 | 71 ms |

The first slice took 62 to 64 s for the last row, so the review fixes did not cause this. A batch evaluates a rule in chunks of 5,000 CVEs. If each one fired at 71 ms, a chunk would take about 6 of the 10 minutes that a job may run. That fits, but a slower host has less room. Nothing was changed for it.

## Quality checks

Documentation only. CI runs the full suite on the pull request.
