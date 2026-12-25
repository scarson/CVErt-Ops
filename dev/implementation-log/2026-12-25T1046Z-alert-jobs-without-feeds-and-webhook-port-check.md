# Alert jobs without feeds, and the port and address check of webhook and SSO issuer URLs

> **Date:** 2026-12-25
> **Commits:** on `claude/scheduler-rule-evaluation` (pull request 608)

## What was built

| Feature | Files | Description |
|---|---|---|
| Alert jobs run whatever `FEED_SCHEDULER_ENABLED` says | `internal/ingest/scheduler.go`, `cmd/cvert-ops/main.go`, `cmd/cvert-ops/feeds.go` | `NewScheduler` takes the feeds, which may be none, and always adds `alert:batch`, `alert:epss` and `alert:zombie_sweep`. `scheduledFeeds` gives `serve` and `worker` the same list |
| Activation sweep every 5 minutes | `cmd/cvert-ops/main.go` | The sweep's job records its run in `feed_sync_state` under `alert:zombie_sweep` |
| Webhook URLs the sender always refuses are refused when saved | `internal/notify/client.go`, `internal/api/channels.go` | `PrivateDestinations.CheckDestination` applies the delivery client's policy to the URL's port and to a host that is an IP address |
| SSO issuer URLs that sign-in always refuses are refused when saved | `internal/api/sso.go` | `validateIssuerURL` calls `CheckDestination` of the `SSO_PRIVATE_*` destinations, from which the client for discovery, keys and the code exchange is built |

## Key implementation decisions

- **The scheduler cannot be built without the alert jobs.** The setting is read where the feed list is built, so no start-up path can leave them out.
- **One policy for saving and sending.** `safeurlConfig` returns the safeurl configuration; `BuildSafeClient` builds the client from it and `CheckDestination` reads the allowed ports from it.
- **The address check is a comparison, not a dial.** safeurl does not export the networks it blocks, so `blockedNetworks` names them. The client's policy gets the same list, so what the check refuses the client refuses. `TestBlockedNetworks_AreThoseOfSafeurl` reads safeurl's source and fails when an upgrade changes its list. Asking safeurl's guard through a UDP dial sends nothing, but it needs a socket: with none to be had it passed every address.
- **No name lookup when saving.** A host name passes on its port alone; the sender judges its addresses on every request.

## Gotchas discovered

- **The scheduler spaces runs by `last_success_at`, so a job that records nothing is due on every tick.** The sweep was declared with a 5-minute interval but ran every minute in every process.
- **Retention cleanup and digests do not depend on the feed scheduler.** The delivery worker's own tickers start them, and the database keeps two processes from starting the same one twice.
- **A listed IP address outside the listed networks cannot be saved,** so the API test of a refused send uses the listed name `localhost`.

- **The ingest endpoint does no realtime evaluation.** Pushed CVEs reach the rules through the batch job alone. Its first run has no cursor and reads the whole corpus, so an installation that ran without the job gets the alerts it missed at once; matches with an open event are not sent again.

## Quality checks

- **go build ./..., go vet, golangci-lint** on the changed packages: clean
- **Tests:** `cmd/cvert-ops`, `internal/ingest`, `internal/config` and `docker` in full; the new and affected tests of `internal/notify` and `internal/api` by name; the whole suites in CI
