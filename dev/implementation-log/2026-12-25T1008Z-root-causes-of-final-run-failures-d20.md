# Test-suite audit: root causes of the final run's failures; decision D20

Written at 10:08 UTC on 2026-12-25 by the campaign orchestrator, from the two
child sessions' reports. The orchestrator has read neither diff yet.

- **Feed archive tests (6 cases):** the tests' probe. `Stat` on a closed file
  returns `os.ErrClosed` on Unix and "The handle is invalid" on Windows. The
  `store-data` session changed both probes to `Seek`; six breaks that leak
  the archive turn the tests red on this host, so the product does close and
  remove it. `TestDownloadToTemp_LeavesNoFileBehind` skips on Windows for a
  different, documented reason.
- **Documentation command tests (2 cases):** CRLF in the checked-out Markdown
  files, proved by the `api` session. Fixed where the tests read the files.
- **Report schedule tests (12 cases):** the tests are right. API answers
  carry the server process's local offset wherever a handler formats a
  scanned `timestamptz` without `.UTC()`, across most of `internal/api`. This
  is a public-contract defect that a UTC process hides. Decision D20 in
  `dev/test-suite-audits/2026-12-14/DECISIONS.md`: fix it in the connection
  pool, as its own pull request under TDD, by the `api` session.
- **One more weak test,** found by the `api` session by running the package
  in a Tokyo process zone: `TestAuditAPI_Filters/DateRange` passes on an
  error it does not check.

All four are in `FINDINGS.md`.

Full suite: failed at `e5f571a6` (20 cases in 4 packages, all host-dependent); last passing full run at `36c52358`.
