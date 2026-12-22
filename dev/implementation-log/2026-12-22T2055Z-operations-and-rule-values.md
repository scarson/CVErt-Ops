# Operations rules, retention runs and rule values

> **Date:** 2026-12-22
> **Commits:** `4f8da7a3`.. on `claude/operations-and-rule-values`

## What was built

| Feature | Files | Description |
|---|---|---|
| Paused feeds alert nobody | `internal/metrics/feed.go`, `internal/ingest/feed_metrics.go`, `internal/doctor/checks.go`, `deploy/grafana/` | `cvertops_feed_paused`; `FeedConsecutiveFailures` leaves paused feeds out; the doctor names them with their failures, and does not judge a feed that is no longer configured. The dashboard turns red where the alert fires |
| `FeedNeverSucceeded` across restarts | `deploy/grafana/alerts.yml` | Counts recorded points of the last two days instead of using `for` |
| Retention in several runs | `internal/retention/runner.go`, `internal/worker/job.go`, `ContinueJob` | A run cut off at its max runtime continues in the same job an hour later, with the next table |
| `EXTERNAL_URL` without a trailing slash | `internal/config/config.go` | Removed once, at load |
| White space around exact values | `internal/alert/dsl/validator.go`, `internal/ecosystem/ecosystem.go` | Refused with an error that quotes the value |
| Located errors of saved searches | `internal/api/saved_searches.go`, `dsl.ValidateSearch` | One error per problem under `body.query_json`; a regex refusal suggests nothing a search cannot have |
| White space around watchlist text | `internal/api/watchlists.go`, `internal/apiclient/watchlistitem/` | Refused by the server, the CLI and the MCP tool, for every kind of item |
| Values of the wrong JSON type | `internal/jsontype/`, `internal/alert/dsl/parser.go`, `internal/api/contract.go` | "must be a string, not a number" instead of the decoder's text |
| Problem types of alert rule conflicts | `internal/api/alert_rules.go`, `internal/api/edit_refusal.go`, `RuleForm.vue` | `alert_rule_name_taken`, `alert_rule_activating`; an `editRefusal` carries a type |
| A report run without a channel | `internal/api/reports.go`, PLAN.md §12.1 | Documented and pinned by a test; the behaviour is unchanged |
| Admin commands of the runbooks | `docs/deployment/` | Use the site admin's cookie; a test sends each to a server |
| Compose commands of the runbooks | `docs/deployment/`, `docker/compose_test.go` | Name the Compose file, the environment file and, for a build, the profile; run only the image's own binaries; a test checks each |

## Key implementation decisions

- **The server never pauses a feed.** After failures it waits longer between runs (`backoff_until`, circuit breaker). Only an admin sets `paused_at`, so "paused" always means on purpose, and one gauge is enough to tell the two apart.
- **The doctor's failure threshold is the alert's** (more than 5 in a row; it was 10), so both report the same feeds.
- **A cut-off retention run hands over the next table, not a list of what is left.** The run that gets through every table completes the cleanup. A table that was finished in an earlier run costs one empty batch in the next.
- **The pause between two retention runs is one hour** and counts as the job being pending, so the hourly check enqueues no second one.
- **White space a person sent is refused, not trimmed.** A trimmed value would be stored differently from what the client sent, and each of the ways to send conditions would need the same trimming. All of them use `dsl.Validate`.
- **A query that the language model wrote is trimmed** (`dsl.TrimExactValues`). The person did not write the value and cannot correct it, so a refusal would end in a 502 that a second try need not cure.
- **The JSON messages are built from the error's fields** (`jsontype.Mismatch`). Locations and status codes stay as they were.
- **A report without a channel still advances `last_run_at`.** Holding it would make the first digest cover all the time without a channel.

## Gotchas discovered

- **`for:` in a Prometheus rule restarts when the series is interrupted or a label changes.** A long `for` therefore never ends on an instance that restarts more often. Aggregate the instance away and count points over a range.
- **`unless` without `on` compares every label**, so a gauge from another process of the installation does not match.
- **`encoding/json/v2` picks "cannot" or "unable to" at random once per process.** A test that required one of them failed in about half of all runs, and clients read either (implementation-pitfalls.md API-19).
- **`docker compose` from the repository root needs `-f` and `--env-file`**, and `build` without `--profile app` builds nothing and reports success.
- **The renderers in `internal/notify` still remove a trailing slash** from the base URL they are given; that is their contract, with tests of their own.

## Quality checks

- **Tests:** the changed packages locally, the whole suite in CI; results are in the pull request
- **Alert rules:** `promtool check rules` and a `promtool test rules` file with restarts, changing instance labels and paused feeds, failing before the change and passing after it. The file is not in the repository, which has no promtool step
- **Linter:** golangci-lint, oxlint and eslint on what changed
