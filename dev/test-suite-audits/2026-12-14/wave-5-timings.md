# Wave 5: package checks on `dev` after the golden servers, the reroute and default-logger packages

> **Campaign:** test-suite audit of 2026-12-14. Rules: `CAMPAIGN.md` in this directory (section 10: after each wave of merges the affected packages run on `dev`, one at a time).
> **Run by:** the orchestrator on 2026-12-14 with `test-targeted go --whole-package`, one `go test` process at a time, no `-race`, on a detached checkout of `dev` at `d6b1ea27`, from 20:34:18 to 20:37:50 UTC, plus one rerun of a single test at 20:39:48 UTC.
> **Logs:** `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-5\` (labels `wave5-<package path with dashes>`). Earlier waves: `wave-1-timings.md` to `wave-4-timings.md`.

These are pass/fail checks. Each package ran once. The wall times are not measurements: the host was shared, and the Docker VM's clock was running fast against the host's (see "The one failure" below).

## What wave 5 contains

Fix PRs merged since the wave 4 checkout (`cac4bbbe`), by package:

| Package | PRs |
|---|---|
| `internal/testutil` | #438 (fixture transport sends exactly the caller's headers), #440 (the Ryuk test runs in parallel with its own session ID), #446 (golden feed servers for NVD, MITRE, MSRC and Red Hat), #453 (merge-backed bulk CVE helpers), #457 (`CaptureDefaultLog` built on `defaultlog`) |
| `internal/testutil/reroute` | #447 (new package: a transport that sends every request to one test server) |
| `internal/testutil/defaultlog` | #457 (new package: snapshot and restore of `slog`'s default and the `log` package together) |
| nine feed packages and `internal/ingest` | #436 (golden tests on the shared fixture client), #448 (golden tests on the shared golden servers), #452 (nine hand-written transports replaced by `reroute.To` at 54 sites), #461 (11 default-logger swaps through `defaultlog`) |
| `internal/store` | #441 (ingest helpers on `MustIngest`) |
| `internal/api` | #437 (a subtest named by route instead of by generated ID), #455 (the MCP transport test restores the `log` package) |
| `internal/config`, `cmd/cvert-ops` | #460 (default-logger restores through `defaultlog`) |

The checkout also contains other sessions' work: PR #409 (device-bound browser sessions), PR #443 (MCP data tools) and PR #450 (the `cvert` CLI). Their packages `cmd/cvert`, `internal/apiclient` and `internal/mcpserver` were not run here; CI ran them on those PRs, and the final full-suite run covers them.

## Result: 17 of 18 packages pass; `internal/api` fails one test for an environment cause

| Package | Result | Cases | Skips | Wall |
|---|---|---:|---:|---:|
| `internal/testutil` | PASS | 152 | 0 | 30.39 s |
| `internal/testutil/reroute` | PASS | 12 | 0 | 1.85 s |
| `internal/testutil/defaultlog` | PASS | 18 | 0 | 1.50 s |
| `internal/config` | PASS | 59 | 0 | 1.63 s |
| `cmd/cvert-ops` | PASS | 85 | 0 | 18.91 s |
| `internal/ingest` | PASS | 62 | 0 | 11.84 s |
| `internal/feed/epss` | PASS | 52 | 3 | 10.13 s |
| `internal/feed/nvd` | PASS | 76 | 0 | 2.41 s |
| `internal/feed/mitre` | PASS | 78 | 0 | 3.58 s |
| `internal/feed/redhat` | PASS | 45 | 0 | 2.03 s |
| `internal/feed/msrc` | PASS | 20 | 0 | 1.96 s |
| `internal/feed/ghsa` | PASS | 67 | 0 | 2.07 s |
| `internal/feed/kev` | PASS | 74 | 0 | 1.90 s |
| `internal/feed/osv` | PASS | 70 | 0 | 2.02 s |
| `internal/feed/generic` | PASS | 145 | 1 | 10.60 s |
| `internal/store` | PASS | 895 | 0 | 33.58 s |
| `internal/api` | **FAIL** | 2,389 (4 failed) | 1 | 64.78 s |

No run waited for a database slot.

Skips, none new: the three `internal/feed/epss` stubs that call `t.Skip` unconditionally (`TestApply_TODO`, `TestApply_ShortCircuitSameDay_TODO`, `TestApply_InvalidGzip_TODO`; recorded for Sam in `inventory-internal-feed.md`), `TestLive_PresetsAgainstVendors` in `internal/feed/generic` (a live test against vendor sites, off by default), and `TestCheckIntegration_TargetedPatches/Mixed_snapshot` in `internal/api`, as in every earlier wave.

## The one failure: a 10 s Postgres timer measured with the host's stopwatch, on a VM whose clock runs fast

`TestDryRun_StatementTimeoutAnswersTimeLimit` (`internal/api/dry_run_failure_test.go:128`) failed in both subtests, which with their two parents makes the four failed cases. It holds an exclusive lock on `cves`, posts a dry-run through each route, and requires a 503 with the time-limit problem type **and** an elapsed time of at least 10 s, the statement timeout. Both subtests received the correct 503 and problem type. They failed only the elapsed-time check: "answered after 9.5850348s" and "answered after 9.5904906s".

Rerun alone three times (`--count 3`, label `wave5-api-dryrun-timeout-rerun`): two runs failed the same way (9.62 s and 9.63 s; 9.58 s and 9.59 s) and one passed (10.95 s). In wave 4 the same test passed at 10.02 s and 10.03 s.

Cause, measured and not only inferred: the timer is Postgres's `statement_timeout`, which runs on the Docker VM's clock, and the stopwatch is `time.Since` in the test process on Windows. The only source of the time-limit error is that statement timeout (`internal/alert/dryrun_tx.go:40`, set at `internal/alert/evaluator.go:942`). Two samples of `date` in the WSL VM against the Windows clock, taken right after the failure:

| Sample | Host elapsed | VM elapsed | VM rate against host |
|---|---:|---:|---:|
| 1 | 20.125 s | 21.107 s | +4.9% |
| 2 | 40.137 s | 40.553 s | +1.0% |

The VM's offset from the host moved from -526 ms to +457 ms in the first sample and was back at -616 ms at the start of the second, so the VM clock runs fast and is stepped back at intervals. A clock 4% fast ends a 10 s timer after 9.6 s of host time, which is what the test reported five times. The VM's kernel log shows it booted at 20:15:56 UTC, two minutes after the host resumed from its second sleep of the day (20:13:41 UTC), with `tsc` as its clock source. Why the rate is wrong after that boot was not investigated.

What this means:

- It is not a regression in `dev`. No wave 5 PR touches the dry-run test or the statement timeout, and the response itself was correct.
- The other 2,385 `internal/api` cases passed. `internal/api` is still owed a whole-package pass once the VM clock is right. That needs a restart of the WSL VM (and so of Docker), which kills every session's containers. The orchestrator did not restart it. The final full-suite run needs the clock checked first.
- The test's lower bound compares two clocks. On a healthy host they agree to well under 1%, and the bound has a purpose: it shows the answer came from the statement timeout and not from something earlier. It is recorded in `FINDINGS.md` section 4 and left unchanged.
- Any wall time taken on this host since 20:15:56 UTC that spans the container boundary is suspect by a few percent. The other five sessions were told at about 20:41 UTC.

## Case counts against wave 4

| Package | Wave 4 | Wave 5 | Removed | Added | Accounted for by |
|---|---:|---:|---:|---:|---|
| `internal/testutil` | 100 | 152 | 0 | 52 | tests added with the golden feed servers, the bulk CVE helpers, the fixture transport header test and the Ryuk test's own session |
| `cmd/cvert-ops` | 85 | 85 | 0 | 0 | case set identical by name and status (`diff-cases` SAME) |
| `internal/store` | 774 | 895 | 5 | 126 | removed: `TestRefreshTokenCRUD` and four `TestConsumeRefreshToken_*` tests, by PR #409's commit `0411b15b` (refresh decided under the browser session lock), another session's work. Added: that PR's browser-session and DBSC tests. No campaign PR in this wave added or removed an `internal/store` case (PR #441 compared SAME) |
| `internal/api` | 2,218 | 2,389 | 3 | 174 | removed: `TestEnrollmentConfirm_IgnoresOtherUsersPendingToken` and `TestTOTPSetup_IgnoresAnotherUsersPendingToken`, by PR #409's commit `43787407` (a successor, `TestEnrollmentConfirm_IgnoresOutOfOrderPendingToken`, is on `dev`), and the one subtest whose name held a generated ID, renamed by PR #437. Added: PR #409's and PR #443's tests and the three route-named subtests of PR #437 |

The removed tests in `internal/store` and `internal/api` are another session's, in a PR this campaign did not review. They are listed here so that the campaign's own rule (every removed case accounted for by name) can be checked against them; whether each has a successor was confirmed only for the enrollment test. The added cases were attributed by package and PR, not checked one by one.

The feed packages, `internal/ingest`, `internal/config`, `reroute` and `defaultlog` were not in wave 4. Each PR that changed them compared its packages' case sets before and after (`diff-cases` SAME, except one `epss` case removed as an exact duplicate, recorded as decision D14 in `DECISIONS.md`).

## Rerun of `internal/api` at 22:14 UTC: still one test failing, by less

A third clock sample at about 22:13 UTC read 30.05 s in the VM against 30.11 s on the host, so `internal/api` was run again, whole package, on `dev` at `ec2e052b`, from 22:14:48 to 22:15:51 UTC (label `wave5b-internal-api`): 2,443 cases, 2,438 pass, 1 skip, 4 fail. The four are the same test and its parents. It answered after 9.909 s and 9.912 s, where the earlier run had 9.585 s and 9.590 s.

Two conclusions:

- The VM clock is closer to the host's than it was, and still about 1% fast. The 30 s sample could not show a 1% difference: its own uncertainty is about 0.1 s in 30.
- The test has almost no margin even on a healthy host. In wave 4 it passed at 10.02 s and 10.03 s, so a difference of about 0.2% between the two clocks is enough to fail it. Waiting for a better clock is therefore not a reliable way to get a pass.

The orchestrator assigned a change to the `api` session at 22:16 UTC: the test reads the database's own clock (`SELECT clock_timestamp()`) before the requests and after each answer and requires that difference to be at least 10 s, so the timer and the measurement share one clock and the bound is as strict as before. The reasoning is decision D17 in `DECISIONS.md`.

## `internal/api` passes at 22:32 UTC, after the test was changed

PR #500 (merged at 22:31 UTC as `b8f5c952`) makes the test measure its wait on the database's clock. Its logs show the mismatch directly: in one run the same wait read 10.013 s and 10.018 s on the database clock and 9.849 s and 9.853 s in the test process. With the product's timeout temporarily set to 9.5 s the changed test fails at 9.52 s, so the 10 s bound still catches an early answer.

`internal/api`, whole package, on `dev` at `b8f5c952`, from 22:32:12 to 22:33:11 UTC (label `wave5c-internal-api`): **PASS**, 2,443 cases, 2,442 pass, 1 skip (the same one as in every wave), 0 fail, 58.58 s. Against the 22:14 run the case set is identical by name, and the only status changes are the four dry-run cases from fail to pass. Against the first wave 5 run (`d6b1ea27`) one case is gone, `TestMiddleware_Recoverer_CVEPanic`, which PR #478 renamed to `TestAuthDiscover_NilStoreAnswers503AndServerStaysUp`, and 55 are added by the PRs merged in between.

With this, every package of wave 5 has passed on `dev`.

## Still to run

`internal/alert`, `internal/notify` and `internal/merge` had no campaign change in this wave. The full suite runs once at the end of the campaign.

Full suite: not run since `36c52358`.
