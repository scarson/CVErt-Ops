# Test-suite audit: PR 574's cases and three breaks reproduced on dev; two host failures found

Written at 08:55 UTC on 2026-12-25 by the campaign orchestrator, from the
`alert-notify` session's report of the same minute.

- The case comparison by name across the merge of pull request 574
  (`555abeff` to `d17006cb`) shows no removed case in `internal/alert`,
  `internal/notify` or `internal/store`, one rename and 14 added cases. Three
  breaks went red. The table and the break list are in
  `dev/test-suite-audits/2026-12-14/review-pr-574-alert-and-notify-tests.md`.
  The "after" runs are the campaign's check of those three packages on dev
  `d17006cb`: 393 of 393, 742 of 745 and 1,110 of 1,111 pass.
- The four failing cases are two findings, both in `FINDINGS.md` and both
  unrelated to 574: embedded email templates checked out with CRLF on
  Windows, and a browser-session test that compares a time stored as
  `LEAST(server time, database time)` with the server time exactly. Docker's
  clock was 26 to 37 ms behind the host at 08:53 to 08:54 UTC.
- Assigned to the `alert-notify` session at 08:55 UTC: one pull request with
  a `.gitattributes` line for the templates and the browser-session test
  measured against database clock readings, with two breaks.
- The `store-data` session's pull request 585 is open and CI is running. It
  was asked to put its last two edits in front of Astra before it reports
  the pull request ready.

Full suite: not run since `36c52358`.
