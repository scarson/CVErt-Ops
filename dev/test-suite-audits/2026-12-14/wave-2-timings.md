# Wave 2: package checks on `dev` after the parallel-corpus and small-package PRs

> **Campaign:** test-suite audit of 2026-12-14. Rules: `CAMPAIGN.md` in this directory (section 10: after each wave of merges the affected packages run on `dev`, one at a time).
> **Run by:** the orchestrator on 2026-12-14 with `test-targeted go --whole-package`, one `go test` process at a time, no `-race`. Four packages twice each from 09:01:53 to 09:11:50 UTC at `048574ec`; eleven more once each from 09:13:49 to 09:16:28 UTC at `36bd16ed`.
> **Logs:** `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-2\` (labels `wave2-<package>-<run>` and `wave2b-<package>`). Baseline logs: `...\2026-12-14\baseline\` (commit `36c52358`). Wave 1: `wave-1-timings.md`.

## What wave 2 contains

Fix PRs merged since the wave 1 runs, by package:

| Package | PRs |
|---|---|
| `internal/alert` | #367 (six corpus tests and one NVD golden test made parallel) |
| `internal/api` | #366 (server, request and caller helpers, used by the org tests), #374 (three corpus tests made parallel) |
| `internal/store` | #373 (three corpus tests made parallel) |
| `internal/merge` | #373 (fourteen tests made parallel) |
| `internal/notify` | #372 (three SMTP failure tests dial a closed port), #380 (the closed-port helper returns a port no test server can be given) |
| `internal/feed/redhat`, `msrc`, `ghsa`, `epss` | #375 (no real rate-limit waits; three tests pin the production limiters; three `epss` database tests parallel) |
| `cmd/cvert-ops`, `internal/retention`, `internal/audit`, `internal/secure`, `internal/ai` | #379 (logs asserted, waits removed, one test given its first assertion) |
| `internal/testutil` | #377 (the corpus template and `NewCorpusDB`; no caller outside the package uses it yet) |

Other sessions' merges that these runs also contain: #369 (API contract follow-ups, which change tests in `internal/api` and `internal/store`), and documents.

## Result: every package passes

Four packages, two runs in a row each, at `048574ec`:

| Package | Run 1 | Run 2 | Cases (pass / fail / skip) | Top-level tests parallel | Wave 1 (one run) | Baseline (one run) |
|---|---:|---:|---|---|---:|---:|
| `internal/merge` | 21.52 s | 20.37 s | 351 / 0 / 0 | 207 of 209 (was 193) | 53.87 s | 38.09 s |
| `internal/store` | 34.81 s | 32.64 s | 774 / 0 / 0 | 667 of 669 (was 664) | 92.19 s | 76.31 s |
| `internal/api` | 84.69 s | 101.04 s | 2,115 / 0 / 1 | 1,154 of 1,236 (was 1,137 of 1,222) | 117.68 s | 138.67 s |
| `internal/alert` | 144.32 s | 127.07 s | 276 / 0 / 0 | 42 of 124 (was 35) | 199.99 s | 349.46 s |

The one skipped case in `internal/api` is `TestCheckIntegration_TargetedPatches/Mixed_snapshot`, as in the baseline and wave 1.

Eleven packages, one run each, at `36bd16ed`:

| Package | Package elapsed | Cases (pass / fail / skip) | Baseline elapsed | Baseline cases |
|---|---:|---|---:|---:|
| `internal/feed/redhat` | 0.28 s | 43 / 0 / 0 | 5.21 s | 42 |
| `internal/feed/msrc` | 0.23 s | 18 / 0 / 0 | 4.17 s | 17 |
| `internal/feed/ghsa` | 0.19 s | 66 / 0 / 0 | 1.18 s | 65 |
| `internal/feed/epss` | 8.67 s | 49 / 0 / 3 | 10.62 s | 52 |
| `internal/ai` | 0.11 s | 40 / 0 / 0 | 0.24 s | 35 |
| `internal/secure` | 7.30 s | 20 / 0 / 0 | 6.45 s | 20 |
| `internal/audit` | 5.48 s | 29 / 0 / 0 | 7.85 s | 29 |
| `internal/retention` | 5.52 s | 14 / 0 / 0 | 5.61 s | 14 |
| `cmd/cvert-ops` | 8.11 s | 85 / 0 / 0 | 31.31 s | 85 |
| `internal/notify` | 10.77 s | 448 / 0 / 0 | 24.41 s | 447 |
| `internal/testutil` | 39.19 s | 62 / 0 / 0 | 46.16 s | 22 |

The three skipped cases in `internal/feed/epss` are the three tests that always skip, which are with Sam (`DECISIONS.md`, "Small items from the store and feed inventories"). No package needed a rerun. No container-setup failure occurred.

## What else ran on the host

Recorded because a single run on this host can differ by a factor of two with no code change (`wave-1-timings.md`). The runner's database-slot wait was 0.00 or 0.01 s for every run, so no other session's database run delayed a start.

| Interval (UTC) | Other work announced to the orchestrator | Wave 2 runs it overlapped |
|---|---|---|
| before 09:01 | The fan-out-per-event session's whole-package runs of `internal/store` and `internal/alert`; it sent its done line before these runs started | none |
| 09:03 to 09:04 | Another repository's .NET test selection with an incremental build | `store` run 2, the start of `api` run 1 |
| 09:07 to about 09:10 | The same campaign's Native AOT publish and Release solution build, described by its orchestrator as CPU-heavy | `alert` run 1 |
| 09:10 to 09:12 | Two lighter .NET test runs | `alert` run 2 |
| from 09:14:49 | A network-bound .NET live suite, one test host, no build | the eleven single runs |

Campaign child sessions ran named tests through the same runner during these intervals; they are not listed individually.

## How to read the times

- **The two runs of `internal/merge` and of `internal/store` agree to within 7 %.** Those two pairs are the cleanest numbers in this campaign so far. Against the baseline they are 46 % and 56 % shorter; the baseline is one run under a different load, so the size of the saving is indicative, but the direction is supported by PR #373's own alternating pairs on the named tests (store 61.86 s and 47.20 s before, 23.32 s and 21.29 s after; merge 41.56 s before, 24.83 s after).
- **`internal/api`: 84.69 s and 101.04 s, a 19 % spread with nothing announced beside run 2.** The cause of the slower run is not known. Both are below the wave 1 run (117.68 s) with 28 more cases. PR #374's pair on its three tests (52.24 s to 27.72 s) is the evidence for its part; PR #366 claims no time saving (`DECISIONS.md` D10).
- **`internal/alert`: 144.32 s and 127.07 s.** Run 1 overlapped the CPU-heavy .NET builds, so run 2 is the better figure. Against wave 1's 199.99 s, PR #367's own pair accounts for 65 s (seven tests, 90.08 s to 24.73 s).
- **The four packages together:** 602.5 s in the baseline; 285.3 s in the first runs here and 281.1 s in the second. `go test ./... -p 2` runs packages two at a time, so this is not the suite's wall-clock saving; the full run at the end of the campaign measures that.
- **Single runs of the small packages** show what their PRs' pairs showed: the three feed packages no longer wait on real limiters (10.56 s together in the baseline, 0.70 s here), and `internal/notify` no longer waits 15 s on a dial timeout. `cmd/cvert-ops` at 8.11 s against 31.31 s is mostly load, as wave 1 showed; PR #379's pair for its one changed test there is 5.73 s to 0.33 s. `internal/secure`, `internal/audit` and `internal/retention` are set by one container start each.
- **`internal/testutil`: 39.19 s with 62 cases against 46.16 s with 22.** The package now seeds the corpus twice, once directly for `TestSeedCorpus` and once for the template, and the two seeds run side by side.

## What now sets each package's time

From the second run of each pair (`test-targeted timings --top`):

| Package | Longest tests | What changes them |
|---|---|---|
| `internal/alert` | Serial: `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap` 27.1 s, `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` 22.8 s, `TestDryRunLookback_CandidateCap` 10.1 s, `TestDryRun_CandidateCapFailClosed` 4.0 s (64 s of the 127 s), `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` 14.3 s. Parallel: five corpus tests at 17 to 19 s each | The candidate-cap change (`FINDINGS.md` rank 2), which waits for the fan-out PR; the corpus template for the corpus tests; the watchlist test is in a held file |
| `internal/api` | `TestGetCVEFixStatus_SeededCorpus` 22.9 s and two check-integration corpus tests at 20.6 s (parallel); `TestCVEs_KEVFieldsOnSeededCorpus` 14.0 s and `TestDryRun_StatementTimeoutAnswersTimeLimit` 10.2 s (serial) | `API-U1`: the corpus template and `t.Parallel` in `cves_test.go`, now released. The 10.2 s test stays (`DECISIONS.md`) |
| `internal/store` | Three corpus readers at 16 to 17 s; `TestRecordActivationAlertEvents_FullPage` 12.3 s; two `CPERowsBelow` tests at about 11 s | `U-store-2`: the corpus template. Then `U-store-6` (rank 4a') sets the package's time |
| `internal/merge` | `TestMaterialHash_GoldenCorpusMatchesPins` 14.3 s, `TestSeedCorpus_StoresOnlyCanonicalEcosystems` 13.3 s | Nothing planned: these two test the pipeline that produces the corpus and keep the direct seed |

## Commands

```
test-targeted go --cwd <worktree> --pkg ./internal/<package> --whole-package --label wave2-<package>-<run> --log-dir <runs/wave-2>
test-targeted timings --log <runs/wave-2>/<log>.jsonl --top 12
```

Full suite: not run since `36c52358`.
