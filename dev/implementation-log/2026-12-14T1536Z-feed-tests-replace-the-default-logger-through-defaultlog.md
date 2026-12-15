# Feed tests replace the default logger through testutil/defaultlog

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, a unit from the defect PR #455 found and PR #457 fixed. Plan: `dev/plans/2026-12-14-feed-tests-defaultlog-plan.md`. Commit `2f347018` on branch `claude/feed-defaultlog`.

## What was built

The 11 hand-made default-logger swaps in the `epss`, `generic`, `ghsa`, `kev` and `nvd` adapter tests use `defaultlog.Replace(t, handler)` with the same handler and options. A hand-made swap left the standard `log` package writing to the capture's handler, so every later default-logger line in the test binary was discarded (PR #455). `TestParseNVDResponse` is no longer parallel, because two of its subtests replace the default logger, which `defaultlog` refuses under a parallel test; before this they swapped the process-wide logger while other tests ran. Its other subtests still run in parallel with each other; the `nvd` set took 0.17 s before and 0.21 s after. `epss.CaptureWarnings` and its callers are unchanged. 34 lines removed, 24 added. No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\` (`*dl-*`).

- Case sets: `diff-cases` SAME (generic 31, ghsa 53, kev 73, nvd 68, epss 48).
- The defect, in `nvd`: a named run of `TestParseNVDResponse` and `TestCveToCanonical_MalformedAffectedKeepsTheCVE` shows the second test's warning ("WARN skipping malformed affected array ... CVE-2024-5008") 2 times with `Replace` and 0 times with the two swaps made by hand again. The same in `generic` with `TestCSAFWalk_CursorForAnotherIndexIsDiscarded` (1 line with `Replace`, 0 with hand-made swaps). Both breaks show output lost, not a failing test; `defaultlog`'s own tests assert the restoration.
- Capture-assertion break, all five: a handler level above every record fails generic 2, ghsa 2, kev 20, nvd 3, epss 9 tests. Restored with `git checkout --`.
- `--race --count 3`: PASS for the five sets.
- Astra review (turn 22): no conversion defects; three record corrections applied.
- `golangci-lint run --allow-parallel-runners ./internal/feed/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
