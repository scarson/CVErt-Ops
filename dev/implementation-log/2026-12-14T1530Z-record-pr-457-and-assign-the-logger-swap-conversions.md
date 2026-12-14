# Record PR #457; the logger-swap conversions assigned

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #457 (`internal/testutil/defaultlog`, with `CaptureDefaultLog` rebuilt on it) marked merged; the 13 remaining logger-swap sites assigned to two sessions |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PR #450 merged; its two further slices and the files they hold |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #457 (`e11086a6`, 15:30 UTC), the sixty-second fix PR. Its source was read at the first head and the later change confirmed to be in tests and one comment; four break logs counted, each red; the green CI run matched to the head commit.
- **A conditional skip added in review was checked before merging.** The package's tests skip a parent when a `-run` filter leaves out the subtest it depends on. The three unfiltered runs after the review show no skip, and the filtered run shows the one skip intended.
- **The conversions are split by area:** the five feed adapter test files to the `store-data` session, with the three cautions the `infra` session recorded (the `nvd` sites sit under a parallel parent, the `epss` capture helper is exported to four more callers, each site keeps its handler options), and `internal/config` and `cmd/cvert-ops` to the `alert-notify` session, the second needing `Preserve` and not `Replace`.
- **Evidence asked of each conversion** follows PR #455 where a package allows it: a named run of the swapping test and a later test that logs through the default logger, counting that test's lines before and after.
- **The new `cmd/cvert` package's cost is not settled.** Its one database test took about 5 s on three runs and 19.26 s on a fourth, by its session's report. The final full-suite run is where it is read.

## Quality checks

- **Tests:** none run for this commit; documentation only.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
