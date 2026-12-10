# PLAN.md and pitfalls: Slack as a webhook format, as built

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §3 task 6 (docs)

## What was built

| Section | Change |
|---|---|
| PLAN.md §11.1 | The `webhook` type line names the `format`. The config key list gains `format` (`json` or `slack`). A paragraph describes it: other values refused, set by the API from the url on create and PATCH when omitted (`slack` for host `hooks.slack.com`, letter case ignored, else `json`), stored config without it delivered as `json`, shown unmasked in API responses, and the test endpoint's Slack test message (not paced). The "Not built: a Slack channel type" paragraph is replaced: Slack is a webhook format, a `type` `slack` channel is refused, Microsoft Teams is not built. |
| PLAN.md §11.2 | Two bullets: Slack pacing (one message per second per destination URL, a limiter shared by every worker in the process, per process; `json` not paced) and `Retry-After` on 429 for any webhook (retry no earlier than the wait when it is at most 1 hour, the attempt still counts; over 1 hour fails the delivery at once with the wait named, recoverable by replay or admin retry). |
| PLAN.md §11.3 | The Slack chunking paragraph is rewritten as built: 20 CVEs per message, sent in order, per-chunk progress in `chunks_sent` in its own transaction, `chunks_destination` as the SHA-256 of format, URL and chunk size, resume rules, replay and admin retry send all, fencing on the claim, at least once per chunk, chunk named in the error. |
| PLAN.md §11.4 | The Slack table row describes the built renderer; the generic webhook row names `format` `json`. The digest paragraph's Slack sentence describes the built renderer. |
| PLAN.md §18 | The phase 3 row says the Slack webhook format is not part of that phase; "Planned and not built" lists Microsoft Teams only. |
| PLAN.md Appendix A | `notification_deliveries` chunk progress columns and the pair constraint, matching migration 000068; A.4 lists 000068. |
| dev/implementation-pitfalls.md NOTIFY-16 | The Slack fix is marked implemented, with the resume behaviour. |

## Key implementation decisions

- **Pacing is described as per process.** `slackPacer` is a package variable, so a `serve` and a `worker` process each pace on their own; PLAN.md says so rather than implying a cluster-wide limit.
- **The 2026-03-18 audit table in implementation-pitfalls.md A.4** (Slack counted as "UNIMPLEMENTED (expected)") is a dated record of that audit and is left as written.

## Quality checks

- Docs only; no tests run. Statements were checked against `internal/notify/webhook.go`, `slack.go`, `slack_delivery.go`, `pacer.go`, `worker.go`, `internal/api/channels.go`, `internal/store/queries/notification_deliveries.sql`, `admin_deliveries.sql` and `migrations/000068_delivery_chunks_sent.up.sql`.
