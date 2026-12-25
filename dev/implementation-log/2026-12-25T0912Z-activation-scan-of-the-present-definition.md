# A rule becomes active only after a scan of its present definition

> **Date:** 2026-12-25
> **Commits:** on `claude/rule-activation-version`, from `d17006cb`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| End of an activation scan | `internal/store/queries/alert_rules.sql`, `internal/store/alert_rule.go`, `internal/alert/evaluator.go` | `FinishAlertRuleActivation` sets `active` or `error` in one `UPDATE` that requires the rule to be activating with the logic, conditions, watchlists and DSL version the scan read |
| Second run of a job | `internal/store/queries/jobs.sql`, `internal/store/jobs.go`, `internal/api/alert_rules.go` | Saving a rule as activating while its activation job runs has that job run once more (`EnqueueJobOrRerun`); `CompleteJob` and `FailJob` honour the request |
| Runs with nothing to do | `internal/alert/evaluator.go` | An activation job whose rule is not activating ends without a scan and without a run record |

## Key implementation decisions

- **The definition is compared, not `updated_at`,** so a rename during the scan does not cost a second scan. The comparison needs no column and no second read.
- **The running job runs again; the scan does not loop and does not return `worker.ContinueWith`.** `EnqueueJob` dropped the second activation while the first job ran. With a continuation, a request made between the scan's last look at the rule and the job's completion is still dropped. Here the request is on the job row, and the statement that ends the run reads it. Each request causes at most one more run, so there is no endless loop, and runs of one rule stay one after the other under the lock key.
- **The request is `run_after > locked_at` on a running job,** which a claim never produces, so no migration is needed. Only `EnqueueJobOrRerun` writes it, so the other queues behave as they did.
- **The second run takes its place in the queue from the request, not from the first run.** `ClaimJob` takes the oldest `created_at` first and activations run one at a time per worker process, so a rule edited during every run would otherwise hold back the activations of every other rule. `EnqueueJobOrRerun` sets `created_at` with the request.
- **Events of the former definition stay open** until their CVEs are evaluated again. A change of an active rule's conditions treats its open events the same way: the scan that follows does not resolve events.
- **`SetAlertRuleStatusIf` is unchanged.** The zombie sweep and the marking of an active rule that does not compile still use it.

## Gotchas discovered

- **A missing baseline event shows only at an unchanged `material_hash`.** A change of the hash fires for an active rule with or without a baseline. An evaluation after a change outside the hash, such as an EPSS score or a watchlist item, is where the baseline prevents an alert.
- **The dropped request did not need an edit during the scan.** Changing an active rule's conditions between the scan's status change and the job's completion left the rule activating with no job, until the sweep marked it `error`.
- **Stale recovery drops the request** if the worker stops responding on the job's last attempt. The job becomes `dead`, and the sweep marks the rule `error`.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** the activation, job queue and rule PATCH tests of `internal/alert`, `internal/store` and `internal/api`, and all of `internal/worker`, pass. Each of 21 deliberate breaks of the changed code failed at least one test. The full suites run in CI on the pull request.
