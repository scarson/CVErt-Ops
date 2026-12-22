# Test-suite audit: PR 574 also overlaps the store-data session's second unit

Written at 21:31 UTC on 2026-12-22 by the campaign orchestrator.

The `store-data` session stopped its second unit (bulk ingest for
`TestRecordActivationAlertEvents_FullPage` and 22 helper-call moves) before
opening a pull request, because draft pull request 574 changes both of its
files. Its finished version stays on its local branch
`claude/store-activation-bulk-ingest` at `5c37691a`. The overlap, what stays
open after 574 and the child's timings are in
`dev/test-suite-audits/2026-12-14/review-pr-574-alert-and-notify-tests.md`.

State of the campaign's sessions: `infra` finished; `alert-notify` and
`store-data` have no free unit and wait on pull requests 574, 566 and 565;
`api` and `web` have nothing assigned. Sam was asked which session owns 574.

Full suite: not run since `36c52358`.
