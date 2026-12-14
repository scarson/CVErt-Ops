# Record the test-suite baseline timings

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Baseline timings | `dev/test-suite-audits/2026-12-14/baseline-timings.md` | One timed run per Go package (40 packages, 965 s, all passed) and one Vitest run: per-package wall-clock, elapsed, test and case counts, serial tests and their time, the 30 slowest tests, host conditions |
| Runner usage | `dev/test-suite-audits/2026-12-14/README.md`, `CAMPAIGN.md` section 5 | Path and usage of `test-targeted`, the tool every campaign session uses to run named tests, with its two host-wide slots for database-backed runs |
| Claimed files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | Test files that the fan-out-per-event work (branch `claude/alert-fanout-on-event`) is changing, which campaign sessions leave alone until that work is on `dev` |
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Replies from the other sessions on the host, moved under the coordination decision they belong to |

No code or test changed.

## Key implementation decisions

- **Serial tests are counted from the log, not from `grep`.** A top-level test is serial if its `-json` stream has no `pause` event. This finds 464 serial tests with 624 s of running time, against 817 s of package elapsed time for the whole suite.
- **Wall-clock per package comes from the start times of consecutive packages**, because the loop that ran the baseline could not compute durations (see below). It therefore includes compilation.

## Gotchas discovered

- **`bc` is not installed in Git Bash on this host.** The baseline loop computed each package's duration with `bc`, so that column of `wall.tsv` is empty. The start times were recorded with `date`, and the durations were derived from them.
- **`sort` and `join` disagree on `/` and `-` unless `LC_ALL=C` is set.** A first per-package table pasted two sorted lists side by side and put `internal/alert/dsl`'s numbers on `internal/alert`'s row. The table in the document is joined on the package key.
- **A message to a session that is in the middle of a turn is queued until that turn ends.** The notice about the runner reached each child session as a new turn after its inventory turn.

## Quality checks

- **Tests:** the baseline itself: `go test -json -count=1 -timeout=900s <package>` for each of 40 packages, one at a time, all exit 0, on `origin/dev` at `36c52358`. Nothing was run for this commit's own changes (documents only).
- **golangci-lint:** not run (no Go file changed).
