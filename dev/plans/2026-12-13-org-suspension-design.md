# Org suspension: what it blocks — design

Date: 2026-12-13. Status: proposed, awaiting Sam's approval.

## Problem

A site admin can suspend an org with `PATCH /api/v1/admin/orgs/{org_id}` (`{"suspend": true}`), which sets
`organizations.suspended_at` (`internal/store/admin_org.go`, `AdminPatchOrg`). The admin UI has a suspend toggle
(`web/src/views/admin/AdminOrgsView.vue`). No request path or worker reads `suspended_at`, so a suspended org
keeps full access: sign-in, sessions, API keys, the SCIM token, alert evaluation, notification delivery and
scheduled reports all continue.

## What the existing documents say

Nothing beyond the toggle itself:

- PLAN.md §7 (auth), §14 (tiers) and §16 (API contract) do not mention suspension. §17 (admin controls) lists the
  admin org API as "list, set tier and overrides, usage" and does not mention suspend.
- `dev/plans/2026-03-10-phase8-ops-operate-design.md` §4 says only "`PATCH /api/v1/admin/orgs/{org_id}` — Update
  tier, suspend/unsuspend" and §5 "suspend toggle". For the analogous user-level control it does specify an
  effect: "Disabled user handling: `disabled_at` ... Auth middleware's user lookup query adds
  `AND disabled_at IS NULL`. Disabled users get 401 on their next API request — no token blacklist needed." The
  design below follows that pattern: enforce at request time, in the credential check, with no token revocation.
- `dev/testing-pitfalls.md` (scheduler checklist item "Scheduler respects pause/disable flags") lists "suspended"
  among the state flags a scheduler must read.

So the semantics are new and need a decision.

## Proposed semantics

Suspension freezes the org: nobody can read or change its data through the API, and the system does nothing on
its behalf. It is reversible and loses no data.

### Requests

| Credential and route | Suspended org |
|---|---|
| Session (cookie or bearer access token) on `/api/v1/orgs/{org_id}/...` | 403, problem type `urn:cvert:error:org_suspended`, for members of the org. A non-member still gets the plain 403 `forbidden`, so suspension is not disclosed to outsiders. |
| API key of the org, on any route (org routes, `/cves/*`, `/whoami`) | 403 `org_suspended`. An API key exists only to act for its org, so it is refused everywhere, not only on org routes. |
| SCIM bearer token on `/api/v1/orgs/{org_id}/scim/v2/*` | 403 SCIM error, detail "organization is suspended" (SCIM error schema, as for a disabled SCIM config). |
| `POST /api/v1/auth/invitations/{token}/accept` for an invitation to the org | 403 `org_suspended`; no membership is created. The invitation stays valid and can be accepted after unsuspend if it has not expired. |
| Sign-in (password, OAuth, OIDC through the org's SSO connection), MFA, refresh, logout, password reset | Unaffected. Sign-in is a user action, not an org action, and a user may belong to other orgs. |
| `GET /auth/me`, `GET /whoami` (session) | Unaffected; each org entry gains `suspended: true/false` so the SPA can show the state. |
| Session on `/cves/*` | Unaffected (global corpus, user identity). |
| `POST /api/v1/orgs` (create org) | Unaffected. |
| Site-admin routes `/api/v1/admin/*` | Unaffected, including usage, deliveries list and retry, and unsuspend itself. |

### Background work

| Worker | Suspended org |
|---|---|
| Alert evaluation: realtime, batch and EPSS | The org's rules are not loaded, so they produce no events and no resolutions. The batch and EPSS cursors are global (`feed_sync_state`), so they keep advancing and nothing is re-evaluated on unsuspend: **no backfill**. |
| Activation scan for a rule created before suspension | Runs normally. It writes baseline events with `suppress_delivery = true` and sends nothing, and it lets the rule reach `active` so it is ready on unsuspend. (Rule creation itself is refused while suspended.) |
| Notification delivery worker | Does not claim the org's `pending` deliveries. They stay `pending` and are sent after unsuspend. These are alerts that fired before the suspension, not alerts missed during it. Admin retry still works; the retried row is then held the same way. |
| Scheduled reports (digests) | A due report of a suspended org is advanced to its next slot without being sent (`last_run_at` moves to the skipped run's cursor). The first digest after unsuspend covers only the time since the last skipped slot: **no backfill digest**. |
| Retention cleanup | Unaffected; it applies the org's retention policy as usual. |
| Feed ingestion, EPSS, search reindex | Unaffected (global corpus). |

### Unsuspend

`suspended_at = NULL` restores every path above on the next request or worker cycle. Nothing is replayed except
the held pending deliveries.

## Questions for Sam

1. **Pending deliveries at suspension time.** Proposed: hold them and send after unsuspend. Alternative: the
   delivery worker cancels them (`status = 'cancelled'`), so nothing queued before the suspension is sent later.
2. **API keys on global routes.** Proposed: refuse a suspended org's API keys on every route, including `/cves`.
   Alternative: refuse only on org routes.
3. **Backfill.** Proposed: none, for alerts and digests. If you want a catch-up instead, alert backfill would need
   a per-org activation-style scan on unsuspend, and a catch-up digest falls out of not advancing the report.

## Enforcement points

One check per credential path, plus one filter per worker query:

- Session and API key on org routes: `RequireOrgRole` (`internal/api/middleware_rbac.go`). The member lookup
  (`GetOrgMemberRoleAndStatus`) joins `organizations` and also returns `suspended_at`, so no extra query. The
  suspension check runs after the membership check, so a non-member sees `forbidden`.
- API key on every route: `tryAPIKeyAuth` (`internal/api/middleware_auth.go`). `LookupAPIKey` joins
  `organizations` and returns the org's `suspended_at`.
- SCIM: `requireSCIMAuth` (`internal/api/middleware_scim.go`). `LookupSCIMConfigByTokenHash` returns the org's
  `suspended_at`; checked after the token and org match, so an invalid token still gets 401.
- Invitation accept: the accept handler checks the invited org's `suspended_at` (the store method locks the org
  row in the accept transaction, so a suspend that commits first is seen).
- Workers: `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` join `organizations` with
  `suspended_at IS NULL`; `ClaimPendingDeliveries` adds `NOT EXISTS` on a suspended org; the digest runner reads the
  org's `suspended_at` with the claimed report and advances without sending.
- SPA: the org switcher and the `/auth/me` org list show a "Suspended" badge; an `org_suspended` problem shows
  "This organization is suspended. Contact your site administrator." instead of a generic error.

The realtime and batch paths read the rule list from the database on every run (the compiled-rule cache is keyed
by rule ID and version and holds no list of rules), so suspension takes effect at the next evaluation.

## Entry points deliberately left open

- Sign-in, MFA, refresh, logout, password reset, email verification: user-level, not org-level.
- Org SSO sign-in (`/auth/oidc/callback`): signs in an existing linked user and creates no membership.
- `/cves/*` with a session.
- Retention cleanup.
- Site-admin routes.

## Related work not on `dev`

The alert-rule feeds plan (branch `claude/feature-plans-2026-12-11`, not pushed) adds a `suspended_at IS NULL`
check to the feed-token access read. That route authenticates with a feed token, not through `RequireOrgRole`, so
it needs its own check when it lands; this design does not cover it.

## Tests

- Session, API key and SCIM token are each refused with the expected status and problem type on a suspended org.
- A non-member of a suspended org gets plain `forbidden`.
- A suspended org's API key is refused on `/cves` and `/whoami`.
- Invitation accept into a suspended org is refused and creates no membership.
- Site-admin routes (list, usage, patch) still work for a suspended org.
- Realtime and batch evaluation produce no events for a suspended org's rule; the delivery worker does not claim
  its pending delivery; the digest runner advances its due report without a delivery row.
- Unsuspend restores each credential path, evaluation and delivery.
