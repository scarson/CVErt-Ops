# Test-suite audit: PR 573 merged; PR 574 duplicates held work and was reviewed read-only

Written at 21:30 UTC on 2026-12-22 by the campaign orchestrator.

## Merged

- Pull request 571 (`infra` session, docs only) merged at 21:15:35 UTC as
  `7fa430aa`: measured `SeedCorpus` cost and two sentences on the shared
  transport in `dev/testing-pitfalls.md`; merge commits of pull requests 470
  and 480 in their plans. The four helpers it names were checked on dev.
- Pull request 573 (`store-data` session) merged at 21:28:25 UTC as
  `a770bcf3`: two alert-event expand tests require the fixture's four events
  before their row loops. It is the campaign's 77th fix pull request. Read by
  the orchestrator: the diff, CI run 51172914630 matched to head `bf8670d6`
  (11 of 11 green), and the three break logs (the query returns no rows: new
  versions fail, old versions pass; three events instead of four: both fail).

## Decisions

- Bulk CVE helper from pull request 453, per caller in the `store` area:
  adopt for `TestRecordActivationAlertEvents_FullPage`; not for callers that
  ingest 1 to 5 CVEs; convert `TestDigestCVEs_TotalCountBeyondLimit` later
  with the raw-insert cleanup, for the raw-insert rule and not for speed.
- The `alert-notify` session's own candidate-cap branch is not pushed. A
  session the campaign cannot identify opened pull request 574 with the same
  change and most of that session's held units. The child reviewed 574
  read-only. The review is in
  `dev/test-suite-audits/2026-12-14/review-pr-574-alert-and-notify-tests.md`.
  Sam was asked which session owns 574 and whether the campaign stands down
  on the alert and notify tests.

## Not done

- No message reached the owner of pull request 574; the campaign commented
  nothing on it.
- `FINDINGS.md` rows for the lockout defect and the missing To header were
  not updated. Pull requests 536 and 546 look like their fixes, by title only.

Full suite: not run since `36c52358`.
