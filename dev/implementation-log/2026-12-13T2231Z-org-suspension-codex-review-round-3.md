# Org suspension: codex review round 3

Codex (`gpt-6.3-astra`, high) reviewed PR #305 at f13414e1. Five findings: three fixed, two declined.

## What was built

| Finding | Fix |
|---|---|
| Orphan recovery could send, after unsuspend, a CVE version recorded with delivery suppressed during the suspension | `OrphanedAlertEvents` leaves out an event the CVE has fired past at a newer material hash for the same rule |
| An older SPA response finishing late could undo a newer suspension state, or an admin's toggle | `orgAccessMiddleware` numbers requests as they start and reports, per org, only responses newer than the last reported; the admin toggle calls `noteOrgSuspensionChanged` |
| The digest test did not prove the share lock | `TestRunDueDigest_SuspendWaitsForRun` holds a run open and checks a concurrent suspend waits on it |

## Key implementation decisions

- **Declined: a digest due within one runner tick (60 s) of an unsuspend can still be sent.** The suspension is
  checked when the runner claims the report; closing that gap needs a record of when the suspension ended.
  Documented in the design.
- **Declined (pre-existing): a request with a body fails after a token refresh.** `refreshMiddleware` retries with
  `request.clone()` after the first fetch consumed the body, so any POST or PATCH that meets an expired token
  answers 503. It affects every such request, not only suspension feedback; recorded as a follow-up.

## Gotchas discovered

- **A lock-wait test must release the goroutine holding the transaction on failure.** Without a cleanup that
  ends the held digest run, a failing `WaitForLockWait` left the transaction open and the test binary hung
  until Go's 10-minute timeout.
- **Retention now keeps pending deliveries**, so `TestCleanupNotificationDeliveries_OrgFilter` seeds finished
  ones; it had seeded the default `pending` status.

## Quality checks

- **Tests:** targeted `internal/store` suites pass; removing `FOR SHARE` from `GetOrgSuspendedForShare` fails the
  new lock test in 4 s. SPA type-check, lint and 683 unit tests pass.
