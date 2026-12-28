# Wave 1: package checks on `dev` after the first fix PRs

> **Campaign:** test-suite audit of 2026-12-14. Rules: `CAMPAIGN.md` in this directory (section 10: after each wave of merges the affected packages run once on `dev`, one at a time).
> **Run by:** the orchestrator, 08:15 to 08:26 UTC on 2026-12-14, with `test-targeted go --whole-package`, one `go test` process at a time, no `-race`.
> **Logs:** `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-1\`. Baseline logs: `...\2026-12-14\baseline\` (commit `36c52358`).

## What wave 1 contains

Fix PRs merged before these runs, by package:

| Package | PRs |
|---|---|
| `internal/alert` | #345 (three corpus tests moved to targeted CVEs) |
| `internal/api` | #347 (`TestSmokeHealthz` on the shared container; eight admin-feed tests parallel) |
| `cmd/cvert-ops` | #350 (automemlimit imported on Linux only) |
| `internal/testutil` | #353 (`SeedCorpus` and NVD `GoldenPatch` without `t.Setenv`; strict `TestSeedCorpus`; fixture clients bound to their own server) |
| `internal/store` | #356 (two tenant-isolation tests able to fail; direct tests for nine methods) |
| `internal/worker` | #359 (pool tests on a virtual clock) |
| `internal/check` | #362 (two property tests as parallel subtests) |
| `web` | #343, #354, #358, #361; the Vitest suite was run in full on each PR head (679 cases at `cdce51f9`), so it is not repeated here |

`internal/merge` has no PR of its own; it ran because it uses `SeedCorpus`.

Other sessions' merges that these runs also contain: #331, #332, #333 and #335 (API contract changes, which add tests to `internal/api` and `internal/store`).

## Result: all eight packages pass

| Package | Commit | Status | Cases (pass / fail / skip) | Package elapsed | Baseline elapsed | Baseline cases |
|---|---|---|---|---:|---:|---:|
| `internal/testutil` | `49caa068` | PASS | 30 / 0 / 0 | 52.74 s | 46.16 s | 22 |
| `internal/merge` | `49caa068` | PASS | 351 / 0 / 0 | 53.87 s | 38.09 s | 351 |
| `internal/worker` | `49caa068` | PASS | 29 / 0 / 0 | 9.71 s | 9.72 s | 29 |
| `cmd/cvert-ops` | `49caa068` | PASS | 85 / 0 / 0 | 14.09 s | 31.31 s | 85 |
| `internal/store` | `49caa068` | PASS | 774 / 0 / 0 | 92.19 s | 76.31 s | 712 |
| `internal/check` | `a6734155` | PASS | 959 / 0 / 0 | 2.35 s | 6.96 s | 857 |
| `internal/alert` | `a6734155` | PASS | 276 / 0 / 0 | 199.99 s | 349.46 s | 259 |
| `internal/api` | `a6734155` | PASS | 2,087 / 0 / 1 | 117.68 s | 138.67 s | 2,047 |

The one skipped case in `internal/api` is `TestCheckIntegration_TargetedPatches/Mixed_snapshot`. The baseline run had one skipped case too.

No package needed a rerun. No container-setup failure occurred.

## How to read the times

**These times are not a before-and-after measurement.** Each package ran once, on a host where other sessions were running their own database tests, and the baseline ran once under a different load. Two facts from these runs show how large that effect is:

- `cmd/cvert-ops` is 2.2 times faster than its baseline, and no PR changed any of its tests' work (#350 moved one import). Every test in it is faster by about the same factor: the first database test, which starts the container and migrates the template, took 19.82 s in the baseline and 7.50 s here; the key-rotation tests took about 3.1 s each and take about 1.2 s.
- `internal/merge` is 41 % slower than its baseline, and nothing in it changed.

So a single whole-package time on this host can differ by a factor of two with no change to the code. The evidence that a PR saves time is the pair of runs in that PR, taken minutes apart in one session on the named tests:

| PR | Tests measured | Before | After |
|---|---|---:|---:|
| #345 | three `internal/alert` corpus tests | 50.9 s | 1.2 s |
| #347 | eleven `internal/api` tests | 15.38 s | 9.02 s |
| #354 | six Vitest specs under node | 2.97 s | 0.48 s |
| #354 | whole Vitest suite, two runs each way | 21.87 s, 25.65 s | 17.29 s, 20.19 s |
| #359 | seven `internal/worker` tests | 10.08 s | 0.39 s |
| #362 | nine `internal/check` tests | 6.63 s | 4.28 s |
| #362 | the same under `-race` | 83.35 s | 37.74 s |

## What the package times do and do not show

- **`internal/alert`, 349 s to 200 s.** #345's own measurement accounts for about 50 s. The serial tests' summed time fell by 132 s (367.76 s to 235.97 s), and three more tests are parallel (35 against 32). The rest of the difference is not attributed: the nine remaining `SeedCorpus` tests each took 14 to 17 s here, which is the audit's "quiet host" figure, so the baseline run of this package was probably taken under more load. The package is still 92 serial tests minus three; the `t.Parallel` PR for its corpus tests is in progress.
- **`internal/worker`, no change at package level.** The seven tests of #359 went from 10 s to 0.4 s when run alone, but the package also starts a Postgres container for its database tests, and that start (about 9 s) overlapped the seven tests before and still sets the package's time. This agrees with the audit, which ranked the finding at "1.2 s wall-clock". The gain of #359 is that the two stale-recovery tests now reach `RecoverStaleJobs`.
- **`internal/check`, 7.0 s to 2.4 s.** Consistent with #362's own pair (6.63 s to 4.28 s) plus lower load. The gain that matters is under `-race` in CI, which these runs do not measure.
- **`internal/testutil`, `internal/merge`, `internal/store`: no saving yet, as expected.** #353 removed the `t.Setenv` that forced the corpus-seeding tests to be serial, but a test only runs in parallel when it calls `t.Parallel`. The callers' PRs (alert, API, store and merge) are in progress. `internal/testutil` has eight more cases and `internal/store` 62 more than the baseline.
- **`internal/api`, 139 s to 118 s, with 41 more cases.** #347's pair accounts for about 6 s. The rest is not attributed.

## What wave 2 must measure

The corpus-seeding tests were 369 s of summed test time in the baseline. To show what the `t.Parallel` PRs save at package level despite the load effect above, each of `internal/alert`, `internal/api`, `internal/store` and `internal/merge` is run on `dev` twice in a row by the orchestrator after those PRs merge, and the pair is compared with a pair taken the same way immediately before the merge where that is still possible. Where it is not, the PR's own before-and-after pair on the named tests is the evidence, and the package time is reported as indicative.

## Commands

```
test-targeted go --cwd <worktree> --pkg ./internal/<package> --whole-package --label wave1-<package> --log-dir <runs/wave-1>
test-targeted timings --log baseline/<slug>.jsonl --log runs/wave-1/<log>.jsonl
```

Full suite: not run since `36c52358`.
