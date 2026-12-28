# Alert-event feed and rule list contract fixes

> **Date:** 2026-12-14
> **Commits:** `843aa1c6`..`b8c177e5` on `fix/alert-feed-contract`

## What was built

| Feature | Files | Description |
|---|---|---|
| `last_match_state` accepts only true or false | `internal/api/alert_events.go` | Any other value, an empty value or a repeated parameter answers 400 "invalid last_match_state (true or false)". Before, any value other than `true` listed resolved events. |
| Rule list `status` accepts only real statuses | `internal/api/alert_rules.go` | `draft`, `activating`, `active`, `error`, `disabled` (the `alert_rules` CHECK constraint, migration 000015), given once; anything else answers 400. |
| `urn:cvert:error:invalid_cursor` | `internal/api/alert_events.go` | An `after` or `cursor` the alert-event list cannot decode answers 400 with this problem type. The constant's comment and the spec say what a poller does: start again without `after` and reconcile by event id. |
| Feed cursor must carry its position | `internal/api/alert_events.go` | `decodeAlertEventFeedCursor` decodes into pointer members, so `{"v":1}`, `{"v":1,"s":null}` and a cursor without `v` are refused. Before, the first two decoded as position 0. |
| `urn:cvert:error:dry_run_busy` | `internal/api/alert_rules.go` | A dry-run with every slot in use answers 503 with this type and `Retry-After: 1`. The evaluator-unavailable 503 and the time-limit 503 are unchanged. |
| Feed description that matches the storage | `internal/api/openapi_spec.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | The ascending feed synchronises current state and is not a history of transitions; the "exactly once per change" claim is removed. Covers upsert by id, commit before storing the cursor, short page, when `next_cursor` is absent, filters and `since`, retention, and `expand` reading current data. |

## Key implementation decisions

- **No cursor on the first empty page.** A start cursor at position 0 was considered so that every ascending page has a `next_cursor`. It would be wrong: migration 000062 gives events that existed when feed positions were added the positions -N to -1, and the feed query is `feed_seq > after`, so position 0 skips them. The handler keeps returning no `next_cursor` for an empty page requested without `after`, and the spec says so.
- **Decode-side struct for the feed cursor.** `alertEventFeedCursor` keeps plain members, so it stays comparable for `TestPageCursorTypes_RoundTrip` in `contract_test.go`; only the decoder uses pointers. `TestDecodeAlertEventFeedCursor` round-trips issued cursors through the decoder, so the two cannot drift apart unnoticed.
- **Refusals tested without a database.** `alert_list_params_test.go` calls the two list handlers on a `Server` with no store: a refusal answers before the store is read, and an accepted query panics on the nil store, which the helper turns into a test failure.
- **Retention text.** `CleanupAlertEvents` (`internal/store/queries/retention.sql`) deletes events whose `first_fired_at` and `last_fired_at` are older than the cutoff, with no `last_match_state` predicate, so open events are deleted too. The spec says "open or resolved".

## Gotchas discovered

- **Org request burst in API tests.** `TestAlertRule_ListWithStatusFilter` answered 429 on its eleventh org request: the free tier's bucket holds about ten requests (`orgRateLimitFromPerMinute`). The test checks only the three statuses it did not already cover; refused values are checked in the database-free test.

## Quality checks

- **golangci-lint (`./internal/api/...`):** 0 issues.
- **Tests:** unit tests without a database: `TestListAlertEventsHandler_RefusedParameters`, `TestListAlertRulesHandler_RefusedStatus`, `TestWriteDryRunFailure_SlotsBusy`, `TestDecodeAlertEventFeedCursor` pass (the first three failed before the change). Database tests, one invocation: `TestAlertEvents_FeedParameterValidation`, `TestDryRun_ConcurrencyLimit` pass; `TestAlertRule_ListWithStatusFilter` passes after the burst fix. Spec guards `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestResponseEncoding` pass. Full suite not run.
