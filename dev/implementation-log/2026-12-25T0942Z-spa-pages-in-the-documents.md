# The SPA pages in the documents, and the whole flow against a real server

> **Date:** 2026-12-25
> **Commits:** on `claude/spa-pages-docs`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md` section 10

## What was changed

| Document | Change |
|---|---|
| `PLAN.md` §18, §20, §20.2 | The status table and "Planned and not built"; the pages that exist and what has no page, taken from the router, the areas under `web/src/router/areas/` and the views |
| `dev/deferred-features.md` | §1.4 (the preview runs on a button), §1.5 (the delivery log exists, the navigation indicator does not), §1.7 (which actions ask for a phrase), §3.2 and F-11 (what a wrong SSO configuration breaks), §3.4 (the feed status page exists), two references to a PLAN.md section with another number |
| The design and plan of the pages | Status lines, and the design's sentence that the SPA has no such pages |
| `PLAN.md` §19.3 | CI runs on pull requests to `dev`, and a push to `dev` runs none; every feed adapter has a golden test. Counts of the test corpus removed there and in the bulk-load paragraph |
| `README.md` | Failed deliveries can also be replayed in the web UI; how SSO is linked and used; which site admin functions have no page; counts of tests and records removed, because they go stale |
| `docs/microsoft-teams.md` | How to create and test the channel in the web UI, beside the API calls |
| `docs/deployment/getting-started.md` §5 | The first user who registers with a password is the site admin; SQL is only for a first user from GitHub or Google and for moving the role |

`CLAUDE.md`, `AGENTS.md`, `docs/client.md`, `docs/agents.md` and the rest of `docs/deployment/` say nothing that the pages made wrong.

## The whole flow

The binary with the embedded SPA, its own PostgreSQL 18, 71 CVEs from `testutil.SeedCorpus` and one CVE through the ingest endpoint, driven in Chromium at 1280 and 375 px:

- **Owner:** created, edited and deleted a watchlist with items, webhook channels, alert rules, a report limited to a watchlist, and saved searches; created and tested an email channel; opened every sidebar entry; set up and removed SSO and SCIM settings.
- **Deliveries:** a scheduled digest and an alert reached a local receiver, listed in `WEBHOOK_PRIVATE_HOSTS`. The signature matched, also with two secrets during a rotation. A receiver that answers 500 left a failed delivery, which was sent again from the delivery log.
- **Viewer, member, admin:** each opened every route of design section 2. The controls shown were compared with the roles in `internal/api/server.go`: none is one that the server refuses to that role.

## Gotchas discovered

- **An instance has at most one site admin:** the unique index `users_single_site_admin` (migration 000030) refuses a second. To move the role, clear it first, in the same `psql -c`, which runs its statements in one transaction. Checked on PostgreSQL 18 with that index: a plain promotion fails while another user holds the role; the two statements move it, and work when nobody holds it.
- **The batch and EPSS evaluations need the feed scheduler:** `alert:batch` and `alert:epss` are entries of it (`internal/ingest/scheduler.go`). With `FEED_SCHEDULER_ENABLED=false`, rules are evaluated only for the CVEs of a feed run, not for one that arrives through the ingest endpoint. To test alerts without reaching the feeds, leave the scheduler on and give the server a proxy that refuses connections.
- **The browser logs a console error for every 4xx answer.** The SSO and SCIM pages read a configuration that may not exist, so a 404 there is expected.
