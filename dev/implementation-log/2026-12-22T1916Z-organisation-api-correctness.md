# Organisation API correctness

> **Date:** 2026-12-22
> **Branch:** `claude/org-api-correctness`

## What was built

| Feature | Files | Description |
|---|---|---|
| Edits under a row lock | `internal/store/edit_row.go`, `internal/api/edit_refusal.go` | PATCH of a channel, saved search, watchlist, group and alert rule reads and writes in one transaction through an edit callback. |
| Alert rule PATCH | `internal/api/alert_rules.go` | `enabled: false` ends disabled, also with conditions in the same request. |
| Tier limits | `internal/store/tier_limit.go` | Count and insert of alert rules, watchlists and invitations under an advisory lock per org and resource. |
| Tier cache | `internal/api/middleware_tier.go` | A tier change drops this process's cached tier, and a read that began before the change is not cached. |
| Records | `internal/api/admin_security_events.go`, audit calls | Audit entries for channel secret rotate and clear, organisation update, delivery replay, rule channel bind and unbind; security events for user enable, tier change, suspend, unsuspend and a single delivery retry. |
| SSO | `internal/store/sso.go` | One domain sent twice is one domain; an identity link belongs to the issuer it was made under. |
| Limits | `internal/api/middleware_tier.go`, `whoami.go`, `deliveries.go` | `POST /orgs` and a session's `whoami` per user; the replay 429 has `Retry-After`. |
| Answers | `groups.go`, `orgs.go`, `alert_rules.go` | 404 below a deleted or foreign parent, 409 for a taken group name, 403 for an admin who changes an owner's membership. |
| Email | `internal/store/auth.go` (`TrimEmail`) | Spaces around an address are not part of it. |

## Key implementation decisions

- **Store methods report whether they changed anything.** `BindChannelToRule`, `UnbindChannelFromRule`, `RemoveGroupMember`, `ClearSecondarySecret` and `ReplayDelivery` return a bool, and the updates return the row before and after, so a handler records changes only.
- **Audit actions keep to the values `audit_log` allows.** A CHECK constraint lists them, so a secret rotation is an `update` of `channel_signing_secret` and its removal a `delete`; a replay is an `update` of `delivery` with `replayed: true`.
- **The body is validated before the limit and before the row is read,** so an invalid request spends nothing and gets the same answer whatever the org holds.
- **Issuers are compared as exact strings,** as OpenID Connect requires. Changing a connection's issuer removes its links in the same transaction and records how many.
- **The email rule sits in the store.** Every flow, SCIM included, passes through those methods, so no handler can forget it.
- **Five orgs at once, then one every three minutes.** An idle bucket is full again within the default `RATE_LIMIT_EVICT_TTL` of 15 minutes, so eviction gives nothing extra.

## Gotchas discovered

- **Audit writes fail quietly.** They are asynchronous and best-effort: an action outside the CHECK list only logs an error, so a test must flush the writer and read the row.
- **One transaction does not hold a limit.** At READ COMMITTED two transactions count the same rows; the lock must come before the count.

## Quality checks

- **go build ./... and go vet:** clean
- **golangci-lint** (api, store, secure, notify, alert, cmd, testutil): 0 issues
- **Tests:** each change had a failing test first; narrowed runs of `internal/api`, `internal/store`, `internal/notify`, `internal/alert` and `cmd/cvert-ops` pass, `internal/secure`, `internal/tier` and `internal/apiclient` in full. Whole packages run in CI.
