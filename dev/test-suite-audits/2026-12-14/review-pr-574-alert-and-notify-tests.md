# Read-only review of PR 574 (alert and notification tests) against the audit's findings

Written at 21:30 UTC on 2026-12-22 by the campaign orchestrator, from the
review the `alert-notify` child session sent at 21:29 UTC. The child read the
pull request; the orchestrator has not re-read it and repeats the child's
claims as the child's.

## Why this review exists

Pull request 574 ("Alert and notification tests: production code paths,
asserted logs, and a refused fire without a payload", branch
`claude/alert-and-notify-tests`) was opened as a draft at 21:21:37 UTC on
2026-12-22 by a session this campaign cannot identify: no session in the
desktop app's list has that branch. It contains the candidate-cap change of
decision D11 (`DECISIONS.md` in this directory) and most of the units the
`alert-notify` session held until the fan-out work merged. The child had
finished its own cap change locally (branch `claude/test-audit-alert-cap` at
`66fb117c`, not pushed) and stopped before opening a duplicate. Its branch
stays local as evidence. Sam decides who lands this work.

## Scope of the read

Head `b9326dad` against merge base `84ebaa5c`. CI was green on all 11 jobs.
No test of the pull request was run. Line numbers are at that head.

## Verdict

The code is good and no defect was found. Before it merges it needs its
evidence written down, a merge order with pull request 566, and Sam's
agreement to one production change.

## For Sam or the owning session

1. **A production change that is not one of the audit's findings**
   (commit `663449a9`, `internal/store/alert_rule.go:409-412`).
   `RecordAlertEvent` now returns `ErrFireWithoutPayload` and records nothing
   when an unsuspended org's match has no payload. Before, it stored the event
   with a null payload, which could never be delivered. The only production
   caller (`internal/alert/evaluator.go:697`) always passes a payload, and the
   change has a test.
2. **Conflict with pull request 566.** The two conflict in
   `internal/alert/evaluator_test.go`. Pull request 566 also adds an
   `updatedAt` argument to `RuleCache.Get` and `Set`, which 574's rewritten
   `TestRuleCache_*` tests call without it. Whichever merges second must fix
   those calls. 574's own overlap list leaves out `evaluator.go` and
   `evaluator_test.go`. It merges cleanly with pull request 565.
3. **It edits `internal/api/mcp_http_test.go`**, a file in the `api` session's
   area. The edit passes a payload in two calls.

## The candidate-cap change against decision D11: met, as far as reading shows

- All three production callers pass `e.maxCandidates` to both
  `candidateSelect` and `runCandidateQuery`: `evaluator.go:784/789` and
  `:807/812`, `lookback.go:85/91`. The dry-run count uses it too (`:510`).
- `New` sets the cap and the chunk size to 5,000. The setter refuses values
  below 1 and sets both. The constructor and SQL-limit tests exist, and the
  limit test covers the evaluation, dry-run and look-back columns.
- No test that sets a small cap runs an activation scan.
- `batch_candidates_test.go`, `dsl/sets_test.go`,
  `internal/api/alert_rules.go` and the keptingest files are unchanged.
- `TestEvaluateBatch_PaginatesMultiplePages` (`evaluator_test.go:2192`) is
  changed: it seeds through the merge pipeline and runs in parallel. It keeps
  1,050 CVEs, the production page size and its assertions, which is what D11
  asks.
- Not shown: the break runs the conditions require, and `go vet` with the
  keptingest tag. The child's four breaks were red on its own equivalent code,
  which does not prove 574's tests.

## The audit's findings in these packages

| Finding | State in 574 |
|---|---|
| Serial tests in `internal/alert` | Done: 87 down to 3, and those 3 read process-wide metrics (`evaluator_test.go:1269`, `org_suspension_test.go:522`, `resolution_notification_test.go:474`) |
| Raw CVE inserts in `internal/alert` tests | Done, none left. Cursor tests set both dates, the no-status fixture checks its status is NULL, rejected CVEs are tested on severity. Seeding 2,005, 1,050 and 1,005 CVEs is now real merges, and no timing is given |
| Rule cache tests | Done: distinct rules, compared by identity |
| Sleeps in `internal/alert` tests | Done, none left |
| The `createTestOrg` helper | Done, the helper is gone |
| Production HTTP client in notify tests | Done except 14 digest and email-digest tests in `worker_test.go` (from `:1277`), left for pull request 565; `slack_delivery_test.go:83` keeps a plain client and is held by 566 |
| Test receivers in notify tests | Mostly done: `httptest.NewServer` calls 36 down to 14. The 10 left in `webhook_test.go` were not judged one by one |
| Asserted logs | The worker part is done outside the digest tests. The dispatcher part looks moot since pull request 540. What a run prints was not measured |

## What a campaign pull request must show, and 574's body does not

- No case set before and after by name, no break runs, no review, and no
  race, lint or timing results.
- By function name no test was found lost in `internal/alert`,
  `internal/notify` or `internal/store`. Four are added and one is renamed:
  `TestPlainHTTPClient_SurvivesCloseOfAnotherTestsServer` is now
  `TestHTTPClients_SurviveCloseOfAnotherTestsServer`, with a subtest per
  client. Subtest names were not compared.
- The body says an implementation-log entry and an update to `FINDINGS.md`
  are still to come.

## Two small leftovers

- **Stale comment:** `evaluator.go:733-735` and `evaluator_test.go:1332-1333`
  say the cursor always moves past unevaluated CVEs. A run with a partial or
  failed rule holds it, for up to 30 batch or 3 EPSS runs (`:218-219`,
  `:315`).
- **SMTP dial without a trailing colon:** still at `resolution_test.go:402`
  and `worker_test.go:573`, `:620` and `:1288`. `email_test.go:169` already
  has it. Without it, port 1 also matches port 10.

## Overlap with the `store-data` session's work (added 21:31 UTC on 2026-12-22)

The `store-data` session read 574's diff at 21:29 UTC and stopped its second
unit before opening a pull request. Its claims, not re-read by the
orchestrator:

- `internal/store/alert_event_activation_test.go`: 574 makes the local helper
  `ingestCVEs` call `TestDB.IngestCVEs` (the bulk helper from pull request
  453), so `TestRecordActivationAlertEvents_FullPage` gets the bulk ingest
  there. The orchestrator had decided to adopt the bulk helper for that test
  only and leave `ingestCVEs` as the per-CVE helper for callers of 1 to 5
  CVEs; 574 changes it for every caller. That is the owning session's choice.
- `internal/store/alert_event_feed_test.go`: 574 changes the payload
  arguments of `RecordAlertEvent`. The 8 `mustCreateAlertRule` calls stay.
- 574 also changes `alert_rule_test.go`, `alert_event_expand_test.go` and
  `retention_test.go`. No fix was seen for the six discarded setup errors in
  `alert_rule_test.go` (lines 898, 936, 1155, 1159, 1225 and 1387 on dev at
  21:13 UTC) or for `TestUpdateAlertRuleRun_WithError`. Both stay open and
  are now held by pull requests 566 and 574.
- Still open after 574: 22 calls of the local helpers `mustCreateAlertRule`
  and `setOrgSuspended` to move to the `TestDB` methods (14 in the activation
  file, 8 in the feed file).

The child's own finished version is on its local branch
`claude/store-activation-bulk-ingest` at `5c37691a`, not pushed, reviewed by
Astra with no blocker. Its numbers, which may help 574's body:
`TestRecordActivationAlertEvents_FullPage` went from a median of 36.47 s to
7.37 s over three alternating pairs, and ingesting 999 of the 1,000 CVEs
fails the test with "written = 999, want 1000".

`alert_event_expand_test.go` was also changed by the campaign's pull request
573, merged at 21:28 UTC, after 574 opened. 574 will meet that change when it
merges dev.

## After the merge: the campaign's reproduction on dev (added 08:55 UTC on 2026-12-25)

Pull request 574 merged at 08:45:00 UTC on 2026-12-25 as `d17006cb`. The
`alert-notify` session then compared the cases by name across the merge,
before `555abeff` and after `d17006cb`, one whole-package run per side, and
ran three breaks. Its report, not re-run by the orchestrator. Logs and the
rename map are in
`C:\Users\Sam\.local\state\cvert-test-audit\2026-12-25\runs\alert-notify\`.

| Package | Cases | Removed | Renamed | Added | After: pass / fail / skip | Package time, before to after |
|---|---|---|---|---|---|---|
| `internal/alert` | 381 to 393 | 0 | 0 | 12 | 393 / 0 / 0 | 132 s to 31 s |
| `internal/notify` | 744 to 745 | 0 | 1 | 1 | 742 / 3 / 0 | 12.5 s to 10.3 s |
| `internal/store` | 1,110 to 1,111 | 0 | 0 | 1 | 1,110 / 1 / 0 | 37 s to 34 s |

Times are single runs on a shared host.

- Renamed: `TestPlainHTTPClient_SurvivesCloseOfAnotherTestsServer` is now
  `TestReceiverClient_SurvivesCloseOfAnotherTestsServer`; the body is the
  same except that it uses the production client.
- Added: in `internal/alert`, `TestNew_CandidateCapIsFiveThousand`,
  `TestSetCandidateCap` (3 subtests) and
  `TestCandidateSelect_LimitIsOnePastCap` (6); in `internal/notify`,
  `TestWorker_ChannelLookupErrorIsLogged`; in `internal/store`,
  `TestRecordAlertEvent_RefusesDeliverableFireWithoutPayload`.
- The four failing cases are not caused by 574: `TestRenderDigest_Title` and
  its two subtests fail on both sides (line endings of embedded templates on
  a Windows checkout), and `TestCreateBrowserSession_StoresSessionAndToken`
  fails when the database clock is behind the host. Both are in
  `FINDINGS.md` and assigned.

Breaks, each red and each restored with a clean `git status`:

- The SQL limit set to 5001 in `candidateSelect`: three rows of
  `TestCandidateSelect_LimitIsOnePastCap` fail.
- `RecordAlertEvent` stores the event without a payload again: only
  `TestRecordAlertEvent_RefusesDeliverableFireWithoutPayload` fails, of 33
  `TestRecordAlertEvent` cases.
- The webhook client follows redirects: `TestSend_RedirectRejected`,
  `TestBuildSafeClient_ReturnsValidClient` and
  `TestBuildSafeClient_PrivateDestinationsKeepClientLimits` fail.

Not checked: the pull request's other break groups, its `internal/api`
counts and its own timings.

The sections above this one describe the pull request as read on 2026-12-22,
before it merged; the two leftovers they name were fixed in the merged
version, by the child's reading of dev.

## Suggested order (written 2026-12-22, before the merge)

Sam's agreement to the production change; break runs for the cap and the new
helpers; case sets by name; one review; then the two leftovers.
