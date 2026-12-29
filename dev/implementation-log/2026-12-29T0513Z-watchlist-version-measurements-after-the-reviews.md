# Watchlist version measurements after the reviews

## What was measured

The figures in the entry "Versions on watchlist items" are from the first slice before its reviews. These are from `main` at `fee9fa58`, which has the review fixes, matched packages in messages, and items without a version that match a CNA's package URL. No code changed for them.

The corpus was built again in the same way from the same archives: about 88,060 CVEs from OSV's archives of eight language ecosystems (without malware records) and the CVE Program's records, all 6,947 with a package URL among them. The loader keeps every tenth of the other records in the order in which its workers finish, so builds differ by a few CVEs. Not in it: NVD, GHSA's own feed, EPSS, KEV and distribution data. The programs were one-off ones, not tests in the repository.

## Mastodon 4.0.2

1,922 components from its `Gemfile.lock` and `yarn.lock`, alerts compared with `check.Evaluate` CVE by CVE. The results are those of the first slice.

| Step | The check lists | Affected | Cannot evaluate only | Open alerts | Missing or extra |
|---|---|---|---|---|---|
| List filled | 502 | 491 | 11 | 502 | 0 |
| Every gem past its fixes | 290 | 275 | 15 | 290 | 0 |
| Old versions back | 502 | 491 | 11 | 502 | 0 |

Every "cannot evaluate" was `cna_cannot_clear`. The dry run gave 502 of 1,025 candidates and the digest 502. Filling the list took 11.5 s of evaluation, the upgrade 3.4 s and the downgrade 4.8 s.

## Cost with the alerts already open

"Before" is `d65f97ee`, the commit on `main` before versions, on the same database and schema. The programs ran in turn, twice each, with nothing else running, on 4 cores shared with the database. Each figure is the mean of the two runs' medians.

| Items | Code | 5,000 CVEs | Dry run | Digest over the corpus | List up to 100 events with their rule |
|---|---|---|---|---|---|
| 100 | before | 89 ms | 108 ms | 220 ms | 14 ms |
| 100 | no versions | 121 ms | 106 ms | 191 ms | 16 ms |
| 100 | versions | 128 ms | 79 ms | 159 ms | 7 ms |
| 2,000 | before | 120 ms | 141 ms | 233 ms | 0.9 s |
| 2,000 | no versions | 116 ms | 155 ms | 261 ms | 0.8 s |
| 2,000 | versions | 147 ms | 89 ms | 441 ms | 42 ms |
| 10,000 | before | 134 ms | 240 ms | 409 ms | 2.3 s |
| 10,000 | no versions | 134 ms | 292 ms | 437 ms | 2.5 s |
| 10,000 | versions | 272 ms | 146 ms | 1.7 s | 148 ms |

- Compare rows within one table only: the machine's speed differs between sessions.
- The dry runs at 2,000 and 10,000 items passed the candidate cap and ended before any version was compared, so they do not show the cost of versions.
- At 100 items the lists had only 13 events (no versions) and 6 (versions).
- Items without a version now find more CVEs, those that only a CNA's package URL names: 29,926 instead of 27,905 in the digest at 10,000 items.

## Cost of recording new alerts

A second program ran a batch of 1,000 CVEs, whose matches all raise new alerts, on four commits in one session: before versions, the first slice (`5842caac`), the first slice after its reviews (`deb733f4`) and `main`. It ran twice in opposite order, three batches each. "Per alert" is the time beyond the same batch with its alerts open, divided by the alerts recorded, as the mean of the two runs' medians.

| Items | Code | Alerts | Before | First slice | After its reviews | `main` |
|---|---|---|---|---|---|---|
| 2,000 | no versions | 68 (`main`: 70) | 8.5 ms | 10 ms | 9.8 ms | 12 ms |
| 2,000 | versions | 31 | | 20 ms | 17 ms | 25 ms |
| 10,000 | no versions | 320 (`main`: 340) | 19 ms | 22 ms | 21 ms | 22 ms |
| 10,000 | versions | 144 | | 41 ms | 43 ms | 64 ms |

The same program timed the evaluation of one CVE whose alert is open, and of one that names no listed package:

| Items | Code | Alert open | No listed package |
|---|---|---|---|
| 2,000 | before | 10 ms | 8 ms |
| 2,000 | `main`, no versions | 10 ms | 9 ms |
| 2,000 | `main`, versions | 19 ms | 8 ms |
| 10,000 | before | 21 ms | 20 ms |
| 10,000 | `main`, no versions | 21 ms | 19 ms |
| 10,000 | `main`, versions | 44 ms | 18 ms |

## What it shows

- **Lists without versions** cost about the same once their alerts are open. Recording a new alert takes 3 ms more: 15% at 10,000 items, 38% at 2,000.
- **Lists with versions**, at 10,000 items, double the evaluation of a matching CVE and of a batch, and make a digest over the whole corpus four times as long. At 2,000 items the digest takes twice as long. A CVE that names no listed package costs the same. Ingestion evaluates each changed CVE for every rule, so these times add up per rule.
- **A new alert decides versions twice.** The write judges the match again (`AlertRecheck`), and then `addMatchedPackages` reads and compares the same items again for the packages that the message names. The second pass came with matched packages in messages, not with the review fixes. It costs about 21 ms per alert at 10,000 items and 7 ms at 2,000, while the transaction holds the org's alert event feed lock. Taking the packages from the first pass would save most of it. That is not done here.
- **The job's time limit.** A batch evaluates a rule in chunks of 5,000 CVEs. If each one raised an alert against 10,000 items with versions, a chunk would take 5 to 6 minutes of the 10 that a job may run, without the fan-out to channels, which these programs do not include. A host half as fast would reach the limit. Alerts recorded by then stay, and the pass is tried again.
- **Listing events** with their rule takes 2.5 s for 10,000 items without versions, as it did before.

## Quality checks

Documentation only. CI runs the full suite on the pull request. An independent review of the first draft found that it left out the baseline for new alerts, had a wrong reason for ruling out the review fixes, and labelled two columns for CVEs that the program had not checked. The second program answers these.
