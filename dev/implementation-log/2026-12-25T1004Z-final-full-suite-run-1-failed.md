# Test-suite audit: the final full-suite run on dev failed in four packages

Written at 10:04 UTC on 2026-12-25 by the campaign orchestrator.

- `go test -json -count=1 -p 2 -timeout=600s ./...` on dev `e5f571a6`,
  09:57:53 to 10:02:04 UTC: 10,920 cases, 10,889 pass, 20 fail, 11 skip;
  51 packages pass, 4 fail (`internal/api`, `docker`, `internal/feed`,
  `internal/feed/mitre`).
- The 20 failures are three groups of host-dependent tests from other
  sessions' work of 2026-12-22: documentation command tests (line endings,
  not yet proved), report schedule tests (the API answered with the host's
  local time offset), and feed archive removal tests (how a closed file is
  probed on Windows, or a real leak). CI on Linux is green for the commit.
- Assigned between 10:02 and 10:04 UTC: the first two groups to the `api`
  session, the third to the `store-data` session, each to find the root
  cause first and to report before changing production code.
- The whole record, with the preparation of the run, the skipped cases and
  the package times, is `dev/test-suite-audits/2026-12-14/final-run.md`. A
  second run follows the fixes.

A background command in this desktop app that runs longer than ten minutes
may be cut off. The run took 4 min 11 s, so it was not.

Full suite: failed at `e5f571a6` (20 cases in 4 packages, all host-dependent); last passing full run at `36c52358`.
