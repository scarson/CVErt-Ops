# Wave 3: package checks on `dev` after the corpus template was adopted

> **Campaign:** test-suite audit of 2026-12-14. Rules: `CAMPAIGN.md` in this directory (section 10: after each wave of merges the affected packages run on `dev`, one at a time).
> **Run by:** the orchestrator on 2026-12-14 with `test-targeted go --whole-package`, one `go test` process at a time, no `-race`, on a detached checkout of `dev` at `2a6953e4`. Timing runs from 10:41:34 to 10:52:00 UTC; eleven more packages once each from 10:52:08 to 10:54:16 UTC.
> **Logs:** `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-3\` (labels `wave3-<package>-<run>` and `wave3b-<package>`). Earlier waves: `wave-1-timings.md`, `wave-2-timings.md`. Baseline logs: `...\2026-12-14\baseline\` (commit `36c52358`).

## What wave 3 contains

Fix PRs merged since the wave 2 runs, by package:

| Package | PRs |
|---|---|
| `internal/alert` | #398 (five corpus tests clone the corpus template) |
| `internal/alert/dsl` | #390 (80 test functions as named table rows; eight cases moved here from `internal/alert`), #403 (guards in the table runners) |
| `internal/api` | #383 (drift guard for the caller helpers), #397 (corpus tests parallel and on the template), #411 (mail tests on the shared SMTP sink, each asserting its message) |
| `internal/store` | #399 (setup errors checked, timestamps independent of the clock), #414 (three corpus readers on the template) |
| `internal/merge`, `internal/ingest` | #388 (ingest tests parallel with the shared log capture; one merge helper) |
| `internal/notify` | #393 (header-injection test decodes the right field), #402 (mail tests on the shared sink), #408 (webhook tests fail when the send fails) |
| `internal/secure` | #384 (writer tests assert their log records) |
| `internal/feed/redhat`, `msrc`, `ghsa`, `epss`, `generic` | #407 (a test per call site that `Fetch` waits on its limiter; the NVD key never reaches the fixture server; handlers no longer call `t.Fatalf`) |
| `internal/testutil` | #389 (shared SMTP sink), #401 (test databases close their handles), #404 (message body in the SMTP readers) |

Merged after the checkout and so not in these runs: #413 (store-level helpers in `internal/testutil`), #415 (`cmd/cvert-ops` migrate test asserts its log), #417 (`internal/store`: one more setup error checked, a helper removed). Each passed all eleven CI jobs on its head.

Other sessions' merges that these runs contain: #382 (a new package `internal/textclean`), #385 and #386 (API guide and generated client). Not contained: #395 (`internal/apiclient`), merged at about 10:44 UTC.

## Result: every package passes

Timing runs, in the order they ran:

| Package | Run | Started (UTC) | Package elapsed | Cases (pass / fail / skip) |
|---|---|---|---:|---|
| `internal/store` | 1 | 10:41:34 | 32.20 s | 774 / 0 / 0 |
| `internal/store` | 2 | 10:42:16 | 37.83 s | 774 / 0 / 0 |
| `internal/api` | 1 | 10:42:58 | 66.33 s | 2,170 / 0 / 1 |
| `internal/api` | 2 | 10:44:13 | 55.21 s | 2,170 / 0 / 1 |
| `internal/alert` | 1 | 10:45:19 | 107.75 s | 268 / 0 / 0 |
| `internal/alert` | 2 | 10:47:10 | 100.80 s | 268 / 0 / 0 |
| `internal/store` | 3 | 10:49:00 | 25.69 s | 774 / 0 / 0 |
| `internal/store` | 4 | 10:49:27 | 25.36 s | 774 / 0 / 0 |
| `internal/api` | 3 | 10:49:55 | 55.95 s | 2,170 / 0 / 1 |
| `internal/api` | 4 | 10:50:54 | 63.90 s | 2,170 / 0 / 1 |

The store and API pairs were repeated because their first pairs disagreed (see "What else ran"). The one skipped case in `internal/api` is `TestCheckIntegration_TargetedPatches/Mixed_snapshot`, as in every earlier run. `internal/alert` has 268 cases where wave 2 had 276: PR #390 moved eight post-filter cases to `internal/alert/dsl`.

Single runs:

| Package | Package elapsed | Cases (pass / fail / skip) | Baseline elapsed | Baseline cases |
|---|---:|---|---:|---:|
| `internal/merge` | 19.40 s | 351 / 0 / 0 | 38.09 s | 351 |
| `internal/notify` | 12.61 s | 474 / 0 / 0 | 24.41 s | 447 |
| `internal/ingest` | 6.63 s | 62 / 0 / 0 | 7.62 s | 61 |
| `internal/secure` | 5.11 s | 20 / 0 / 0 | 6.45 s | 20 |
| `internal/alert/dsl` | 0.69 s | 430 / 0 / 0 | 0.86 s | 289 |
| `internal/testutil` | 39.42 s | 78 / 0 / 0 | 46.16 s | 22 |
| `internal/feed/redhat` | 0.20 s | 45 / 0 / 0 | 5.21 s | 42 |
| `internal/feed/msrc` | 0.16 s | 20 / 0 / 0 | 4.17 s | 17 |
| `internal/feed/ghsa` | 0.16 s | 67 / 0 / 0 | 1.18 s | 65 |
| `internal/feed/epss` | 9.11 s | 50 / 0 / 3 | 10.62 s | 52 |
| `internal/feed/generic` | 6.14 s | 144 / 0 / 1 | 5.99 s | 145 |

The three skips in `internal/feed/epss` are the tests that always skip, which are with Sam. The one skip in `internal/feed/generic` is in the baseline too. No package needed a rerun for a failure. No container-setup failure occurred.

## The three large packages across the waves

Package elapsed, whole package, no `-race`:

| Package | Baseline (one run) | Wave 1 (one run) | Wave 2 (pair) | Wave 3 |
|---|---:|---:|---|---|
| `internal/alert` | 349.46 s | 199.99 s | 144.32 s, 127.07 s | 107.75 s, 100.80 s |
| `internal/api` | 138.67 s | 117.68 s | 84.69 s, 101.04 s | 66.33 s, 55.21 s, 55.95 s, 63.90 s |
| `internal/store` | 76.31 s | 92.19 s | 34.81 s, 32.64 s | 32.20 s, 37.83 s, 25.69 s, 25.36 s |
| `internal/merge` | 38.09 s | 53.87 s | 21.52 s, 20.37 s | 19.40 s (one run) |

The four together: 602.5 s in the baseline; taking the lower run of each wave 3 pair, 200.8 s. `go test ./... -p 2` runs packages two at a time, so this is not the suite's wall-clock saving; the full run at the end of the campaign measures that. The baseline and wave 1 columns are single runs under other loads and are indicative only.

## What else ran on the host

| Interval (UTC) | Other work | Wave 3 runs it overlapped |
|---|---|---|
| until 10:41:36 | Another repository's Release solution build. Its orchestrator reported, from the tool's own time stamps, that it had finished before 10:41:36 | at most the first two seconds of `store` run 1 |
| from about 10:44:34 | A short Go compile and one Go binary build at the start of that repository's live test run, then network-bound work | part of `api` run 2 |
| 10:42 to 10:52 | That repository's two orchestrators held every other CPU-heavy job at the orchestrator's request | none |
| 10:41 to 10:52 | The campaign's own child sessions ran named tests through the runner's second database slot. `store` run 2 waited 4.08 s for a slot; `alert` run 1 waited 0.35 s | `store` runs 1 and 2, `api` run 1, possibly others |
| from about 10:52 | The other repository's builds resumed | the eleven single runs, which are pass or fail checks |

The fan-out-per-event session had no whole-package run in the window.

## How to read the times

- **`internal/store`: 25.69 s and 25.36 s is the measurement; 32.20 s and 37.83 s were taken while child sessions used the other database slot.** The second pair agrees to 0.33 s. The `infra` session's four interleaved runs of the same package at 09:57 to 09:59 UTC, before PR #414 and on an earlier commit, were 30.94 s and 30.91 s with the current clone strategy. PR #414 itself claimed no saving on its three tests, because their three seeds had run in parallel and now one seed is waited for by all three; the package still came down by about five seconds, which is consistent with two seeds' worth of processor time no longer competing with the other 660 tests. That cause is inferred, not measured.
- **`internal/api`: four runs from 55.21 s to 66.33 s.** The `infra` session's four runs at 10:12 to 10:16 UTC on a commit without PR #411 were 56.77 s to 57.22 s. So the package is at about 56 s when the host is quiet and up to about 66 s when it is not, against 84.69 s and 101.04 s in wave 2. PR #411 made the mail tests wait for their mail and its own pair showed its 27 tests about 1.8 s slower; that is not visible at package level.
- **`internal/alert`: 107.75 s and 100.80 s,** against 144.32 s and 127.07 s in wave 2. PR #398's own pairs showed no saving for its five tests on a cold run and a saving from the second iteration on; at package level the five tests no longer run five seeds beside the serial tests.
- **Small packages:** the feed packages are where PR #375 left them; `internal/notify` is at 12.61 s against 24.41 s in the baseline with 27 more cases; `internal/alert/dsl` has 430 cases where it had 289 (130 loop rows became named subtests).

## What now sets each package's time

From the last run of each package (`test-targeted timings --top`):

| Package | Longest tests | What would change them |
|---|---|---|
| `internal/alert` (100.8 s, 183.6 s of summed test time, 42 of 116 top-level tests parallel) | Serial: `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` 20.8 s, `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap` 19.5 s, `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` 12.9 s. Parallel: five corpus tests at 13.6 to 14.6 s each, all waiting for the template's one seed | The candidate-cap change and the `t.Parallel` unit, both waiting for the fan-out PR. The corpus tests cannot go below one seed per binary |
| `internal/api` (about 56 s) | `TestCVEs_KEVFieldsOnSeededCorpus` 23.9 s, `TestCheckIntegration_GoldenCorpus` 21.5 s, `TestGetCVEFixStatus_SeededCorpus` 20.0 s (the one that keeps its own seed), `TestDryRun_StatementTimeoutAnswersTimeLimit` 10.2 s serial | Nothing assigned. The one direct seed could go if `TestGetCVEFixStatus_SeededCorpus` asserted its timestamp another way; the 10.2 s test stays by decision |
| `internal/store` (25.4 s) | Two corpus readers at 18.2 s (waiting for the template's seed), `TestRecordActivationAlertEvents_FullPage` 13.8 s, two `CPERowsBelow` tests at 11.4 and 12.1 s | `U-store-6` (rank 4a' in `FINDINGS.md`), part of it in a file the fan-out work holds |

In all three, the floor is now one corpus seed (about 14 s of real rate-limiter waits and merges, paid once per binary) plus the container start. Removing the adapters' rate-limiter waits from the seed was decided against (`DECISIONS.md` D8: it would be a production change, and the template pays the waits once).

## Commands

```
test-targeted go --cwd <worktree> --pkg ./internal/<package> --whole-package --label wave3-<package>-<run> --log-dir <runs/wave-3>
test-targeted timings --log <runs/wave-3>/<log>.jsonl --top 8
```

Full suite: not run since `36c52358`.
