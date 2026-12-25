# Test-suite audit: the campaign lands PR 574's work in a successor; Docker started

Written at 08:46 UTC on 2026-12-25 by the campaign orchestrator.

## Observed at 08:41 UTC on 2026-12-25

- Pull requests 565 and 566 merged on 2026-12-22 (21:31:22 and 21:45:20 UTC).
- Pull request 574 is still an open draft, head `9adca39b`, last commit 23:16
  UTC on 2026-12-22.
- Open to dev: 108, 539, 574, 578, 579, 580.
- The host booted at 13:33 local time on 2026-12-23 and Docker Desktop was not
  running. The orchestrator started it with `docker desktop start` between
  08:43 and 08:46 UTC, after the `store-data` session reported the missing
  engine pipe. Server 29.10.1 answers, no container was running, and the kept
  volume `cvert-check-ingest-pgdata` is present. The VM clock has not been
  compared with the host since this start.

## Decisions

- Sam answered the question about pull request 574 with "You decide". The
  decision is D18 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`: the
  `alert-notify` session lands 574's work in a successor pull request from a
  campaign branch, with the campaign's evidence, and does not touch 574.
- The `store-data` session does the raw CVE insert unit in
  `internal/store/notification_delivery_test.go`, which no open pull request
  changes, with the local `countPendingDeliveries` helper.

## An error

The message to the `alert-notify` session says Docker was started "at about
08:45 UTC". That time was not read from the clock. The bounds above are.

Full suite: not run since `36c52358`.
