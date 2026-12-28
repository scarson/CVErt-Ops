# Alert and notification tests on production code paths

> **Date:** 2026-12-22
> **Branch:** `claude/alert-and-notify-tests` (PR #574)
> **Plan:** `dev/plans/2026-12-14-test-audit-alert-candidate-cap.md` on `claude/test-audit-alert-cap`; the units are in `dev/test-suite-audits/2026-12-14/FINDINGS.md`, section 6

## What was built

| Part | Description |
|---|---|
| Candidate cap | The cap of 5,000 candidates and the chunk size are fields of `alert.Evaluator`, set by `New`. Only tests can change them (`SetCandidateCap` in `export_test.go`) |
| Evaluator tests | CVEs come from the merge pipeline. No test in `internal/alert` inserts a CVE row with SQL; a few set a row's dates with it |
| Notification tests | `receiverClient` is the client production delivers with, allowed to reach only the receivers a test names. Log lines a test provokes are asserted |
| `RecordAlertEvent` | Returns `ErrFireWithoutPayload` and records nothing for a match with no payload while the org is not suspended |
| Deleted channels | The delivery worker logs a delivery whose channel was deleted at Info, with the delivery and channel IDs. A failed channel lookup stays an error |
| API test servers | `newTestServer` and `newRegisterServer` hold the org rate limiter's clock still |

## Key implementation decisions

- **The API test servers hold the limiter's clock instead of raising the limit.** With the clock held for the whole package, the replay limit tests were the only ones that reached the limit unintended, so no other test needs a higher limit. A held clock makes the eleventh request fail on every run, where a running clock makes it fail only on a fast machine.
- **`ErrFireWithoutPayload` applies only while the org is not suspended.** A suspended org's event stores no payload, whatever was passed.
- **The three alert tests that merge 1,005 to 2,005 CVEs keep their counts.** They cross the production page size, and decision D11 keeps `TestEvaluateBatch_PaginatesMultiplePages` at 1,050.

## Gotchas discovered

- **A merged rejection clears the CVSS and EPSS scores and the KEV fields.** The raw rows with status Rejected and a score of 9 had a shape the product never stores. The tests of rejected CVEs use a rule on severity, which a rejection keeps.
- **The merge stamps `date_modified_canonical` with the Go process's clock, and a report's `created_at` comes from the database's.** A digest test sets its CVEs' time from the report's (`SetModifiedCanonical`).
- **A test can pass on the wrong 429.** With the clock held, `TestReplayDelivery_RateLimited` got its 429 from the org limiter and passed. PR #566 gives its org a higher tier and checks the answer's text.
- **Two branches that merge cleanly can still fail to compile.** Two merges of `dev` brought tests that call helpers this branch removed. `go vet ./internal/... ./cmd/... ./migrations/...` finds that, git does not.
- **A pass does not show that no request was refused.** With the clock held, every API test still passed. Only a probe that printed each refusal with its org's name showed the replay tests.

## Quality checks

- **go build ./..., go vet ./internal/... ./cmd/... ./migrations/..., go vet -tags keptingest ./internal/alert:** clean
- **golangci-lint** (changed packages): 0 issues
- **Tests:** whole packages `internal/alert`, `internal/notify`, `internal/store` and `internal/api` pass. No case is lost against `dev`, subtest names included; one is renamed
- **Breaks:** the converted tests were run against broken product code and failed; the list is in the pull request
- **Times** (whole package, `dev` and branch in turn, load average 12 to 25 on 4 cores): `internal/alert` 195.7 and 128.2 s before, 75.1 and 68.2 s after; `internal/notify` 24.1 and 39.3 s before, 24.6 and 38.2 s after
