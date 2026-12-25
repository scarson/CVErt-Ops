# Test-suite audit: PR 574 merged before the successor started; D18 overtaken

Written after 08:48 UTC on 2026-12-25 by the campaign orchestrator.

- Pull request 574 merged to dev at 08:45:00 UTC on 2026-12-25 as `d17006cb`
  (head `9adca39b`), read from GitHub at 08:48:05 UTC. Decision D18 (a
  successor pull request) was made on a read from 08:41 UTC and is overtaken.
  The `alert-notify` session found the merge before creating a branch.
- Recorded for Sam at the top of
  `dev/test-suite-audits/2026-12-14/DECISIONS.md`: a deletion the pull request
  proposes and did not do, two production changes, and three tests that got
  slower.
- Assigned at 08:48 UTC: the `alert-notify` session reproduces the case
  comparison by name for `internal/alert`, `internal/notify` and
  `internal/store` across the merge (first parent of `d17006cb` against
  `d17006cb`) and three break runs. The "after" runs are the campaign's
  package check of those three packages on dev.
- The `store-data` session was told to rebase its unit and to read on dev
  whether its other held units (six dropped setup errors, 22 helper-call
  moves) are already done by 574.

Full suite: not run since `36c52358`.
