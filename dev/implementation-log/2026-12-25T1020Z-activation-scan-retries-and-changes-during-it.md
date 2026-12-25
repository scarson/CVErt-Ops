# An activation scan can be retried, and covers the CVEs that change during it

> **Date:** 2026-12-25
> **Commits:** on `claude/activation-recovery`, from `94b8df94`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Retry of a failed scan | `internal/alert/evaluator.go` | A failed scan leaves the rule `activating`; the job's next attempt can finish it, and the sweep sets `error` when the job is `dead` |
| Outcome of a scan | `internal/alert/evaluator.go` | The run row and the rule's status are written on `worker.OutcomeContext`, and a failed write is logged. `completeRun` serves every evaluation path |
| CVEs changed during a scan | `internal/alert/evaluator.go` | `evaluateChangedCVEs` evaluates them before the rule becomes `active` |
| Status `error` for the state found | `internal/store/queries/alert_rules.sql`, `internal/store/alert_rule.go`, `internal/alert/evaluator.go` | `SetAlertRuleStatusIfUnchanged` compares the status and definition read; the sweep locks the rules before it reads the job queue |
| Rule and job in one transaction | `internal/store/alert_rule.go`, `internal/api/alert_rules.go` | The store enqueues the job of every rule it creates or edits as `activating` |

## Key implementation decisions

- **Changes made during a scan are recorded with delivery suppressed.** PLAN.md §10.3 promises alerts for changes after activation. A CVE that changes before the scan reaches its page is suppressed in any case, and which side of the page read a change falls on is chance. The matches are visible in the UI and the API.
- **CVEs added to a bound watchlist during a scan are treated the same way.** Before, such a CVE alerted if the next batch run still looked back far enough, and otherwise had no event at all. PLAN.md §9 says to push the list once the rule is `active`.
- **The changes considered start at the time the rule was saved,** not at the start of the scan, so an event recorded by an earlier attempt of the job is resolved if its CVE stopped matching in between.
- **The end of a match is sent only if the alert was.** `ResolveAlertEvent` reads this from the event, so an event the scan recorded closes without a message, and one that was sent before the rule was edited or disabled closes with one.
- **The passes use chunks of the candidate cap (5,000 CVEs), not pages of 1,000,** because each chunk reads all the rule's open events.
- **A pass over the changes is the last one if it took at most one minute,** half of the window the batch and EPSS runs re-read. The other half remains for clock skew and commit delay. After five longer passes the scan fails.
- **The last attempt does not set `error` itself.** The handler is not told its attempt number. The number would not be enough either: if the rule was enabled again during the last attempt, the job gets all its attempts back, which only the statement that ends the job decides.
- **The sweep has no waiting time.** Its 15 minutes covered the gap between saving a rule and enqueueing its job, which one transaction closes. A rule whose job is `dead` is in `error` after the next sweep, which runs every 5 minutes.
- **`FinishAlertRuleActivation` became `SetAlertRuleStatusIfUnchanged`,** with the status read as part of the comparison. It replaces `SetAlertRuleStatusIf`, which has no callers left.

## Gotchas discovered

- **`UPDATE ... WHERE NOT EXISTS (SELECT ... FROM other_table)` does not see what the transaction it waited for wrote to the other table.** After a lock wait, Postgres checks the condition again on the new version of the locked row, but reads the other tables from the statement's own snapshot. Locking in a statement before it is what makes the check sound.
- **A test that ingests CVEs and activates a rule at once has only recently changed CVEs,** so every one of them is evaluated twice. Tests that count page writes, or that check an event is left alone, age the corpus first.

## Measurement

An activation scan of a generated corpus of 300,000 CVEs with 600,000 package rows, on the shared 4-core development machine at a load average of about 19: 26 s for `severity in [critical, high]` (128,572 events), 13 s for `cvss_v3_score >= 9` (42,857), 9 s for a package rule (30), 34 s for a score with a description regex (32,143). The earlier measurement of a limit rule on 2.6 million CVEs was 2 min 4 s (`dev/plans/2026-11-13-product-match-rules-measurements.md`, product match rules measurements). Neither is near the job's 10 minutes.

A pass over changed CVEs costs little beside the scan. On 300,000 CVEs with 85,714 matches, the activation took 12 s with none changed, 13 s with 20,000, 18 s with 100,000 and 36 s with all of them. While four writers merged about 200 CVEs a second it took 1 min 32 s. A second run on 100,000 CVEs with merges and batch runs going on throughout ended, after one more batch run, with an open event for exactly the CVEs that match.

## Known limit

- **Saving the rule between two attempts moves the start of the passes,** since they begin at `updated_at`. If an attempt recorded an event and failed, its CVE stopped matching, and the rule was renamed (or disabled and enabled) more than two minutes later but before the next attempt, the event stays open until the CVE changes again. Nothing is sent. A fix needs a record of when the rule's events were last brought up to date.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** the activation, sweep, job queue and alert rule tests of `internal/alert`, `internal/store` and `internal/api` pass. Deliberate breaks of the changed code are listed in the pull request. The full suites run in CI there.
