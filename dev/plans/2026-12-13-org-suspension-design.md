# Org suspension: what it blocks — design

Date: 2026-12-13. Status: approved by Sam, revised after review.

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
its behalf. It is reversible and deletes nothing beyond what the org's retention policy deletes anyway.

The check is made when a request is authorized or a worker loads its work, as for a disabled user. A request
that passed the check before the suspension committed runs to completion; no tokens are revoked.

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
| Alert evaluation: realtime, batch and EPSS | The org's rules are not loaded, so they produce no events and no resolutions. The batch and EPSS cursors are global (`feed_sync_state`) and keep advancing, and no catch-up scan runs on unsuspend: **no backfill**. "No backfill" means no catch-up scan, not a strict time boundary: the first batch run after unsuspend re-scans the 2 minutes before its cursor (`cursorRescanWindow`), a cursor held by failing rules (up to 30 batch runs or 3 EPSS runs) re-scans further, and the daily EPSS run evaluates every EPSS change since the previous EPSS run, which can include changes made during a suspension shorter than a day. Those CVEs are evaluated for the org's rules as usual. |
| Activation scans already queued (a rule created, edited or re-enabled before the suspension) | Run normally. They write events with `suppress_delivery = true` and send nothing; they can also reopen a resolved event and update its `times_fired`, `last_fired_at` and `feed_seq`, as they do for any org. They let the rule reach `active`, so it is ready on unsuspend. No new scan can be queued while suspended, since rule creation and editing are refused. |
| Notification delivery worker | Claims as usual. In `runClaim`, before taking the org's delivery slot, a claimed delivery of a suspended org is marked `cancelled` under its claim token instead of being sent: the batch stays closed, `attempt_count` and Slack chunk progress (`chunks_sent`, `chunks_destination`) are kept, both error columns are set to "organization suspended", and a lost claim (zero rows updated) is logged as for other claim writes. This covers every source of due pending rows: deliveries queued before the suspension, orphan-recovery fan-out, and a site-admin retry. Only deliveries that come due and are claimed during the suspension are cancelled: a pending delivery that is not yet due when the org is unsuspended (an open debounce batch, a retry waiting out its backoff) is sent normally. A claim already taken when the suspension commits finishes that attempt; a Slack delivery that was released mid-send is cancelled at its next claim with the chunks already posted left posted. After unsuspend, an org admin can resend a cancelled delivery with the existing replay endpoint (`POST /orgs/{org_id}/deliveries/{id}/replay`, which accepts `failed` and `cancelled`), limited to 10 replays an hour per org and only while the delivery row survives retention (90 days by default). Replay resends the whole delivery, including Slack chunks that were posted before the cancellation. Site-admin retry acts only on `failed` deliveries, not `cancelled` ones. |
| Scheduled reports (digests) | A due report of a suspended org is advanced to its next slot without being sent, in the same transaction as the claim: `last_run_at` moves to the skipped run's cursor and the sent-version list is emptied. The first digest after unsuspend covers changes since the last skipped run, with the usual 2-minute re-scan overlap before that cursor (`digestRescanWindow`): **no backfill digest**. |
| Retention cleanup | Unaffected; it applies the org's retention policy as usual. |
| Feed ingestion, EPSS, search reindex | Unaffected (global corpus). |

### Unsuspend

`suspended_at = NULL` restores every path above on the next request or worker cycle. Nothing is replayed
automatically.

Consequences of no backfill, which the admin UI's suspend confirmation should state:

- A CVE that started matching one of the org's rules during the suspension raises no alert unless it changes
  again after unsuspend.
- An open alert event whose CVE stopped matching during the suspension stays open until the CVE next changes.
  When the change that would have resolved it was an EPSS score drop (EPSS is not in `material_hash`), a later
  rise above the threshold after unsuspend finds the event still open with the same hash, so it raises no new
  notification.
- Deliveries cancelled during the suspension are resent only by replay, at most 10 an hour per org and only
  while retention keeps the delivery row.

## Decisions

Sam approved the default semantics on 2026-12-13, subject to a self-review and a codex design review. The
consequences listed above, including the EPSS one, are accepted as the cost of not reconciling state on
unsuspend. The review changed one point:

1. **Pending deliveries:** cancelled at claim time, not held. Holding them would send alerts weeks old on
   unsuspend, keep every held row in the claim query's scan on every cycle, and need a second filter in orphan
   recovery. Cancelling handles every source in the worker, and replay restores a delivery the org still wants.
   It does not discard deliveries that are not yet due when the org is unsuspended.
2. **API keys on global routes:** refused on every route, including `/cves`.
3. **Backfill:** none, for alerts and digests.

## Enforcement points

One check per credential path, plus one filter per worker query:

- Session and API key on org routes: `RequireOrgRole` (`internal/api/middleware_rbac.go`). The member lookup
  (`GetOrgMemberRoleAndStatus`) joins `organizations` and also returns `suspended_at`, so no extra query. The
  suspension check runs after the membership check, so a non-member sees `forbidden`.
- API key on every route: `tryAPIKeyAuth` (`internal/api/middleware_auth.go`). `LookupAPIKey` joins
  `organizations` and returns the org's `suspended_at`. The refusal comes before the key's `last_used_at` update,
  so a refused key does not look used.
- SCIM: `requireSCIMAuth` (`internal/api/middleware_scim.go`). `LookupSCIMConfigByTokenHash` returns the org's
  `suspended_at`; checked after the token and org match, so an invalid token still gets 401.
- Invitation accept: the accept handler checks the invited org's `suspended_at` (the store method locks the org
  row in the accept transaction, so a suspend that commits first is seen).
- Workers: `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` join `organizations` with
  `suspended_at IS NULL`; `ClaimPendingDeliveries` returns whether the row's org is suspended, and `runClaim`
  cancels such a row under its claim token before taking the org's delivery slot; the digest runner reads the org's
  `suspended_at` with the claimed report and advances without sending.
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

## Out of scope, noted as follow-ups

- `RequireOrgRole` does not check `organizations.deleted_at`. No org-delete path exists, so this is latent.
- The admin suspend and unsuspend are not written to the audit log (no admin org action is).
- Orphan recovery (`OrphanedAlertEvents`) recognizes a fanned-out event only by a delivery whose `created_at` is
  at least the event's `last_fired_at` minus one minute. Two pre-existing cases fan an open event out again
  whatever the delivery's status, suspension or not: an event appended to a debounce batch more than a minute
  after the batch was created (appending keeps `created_at`), and any open event whose deliveries retention has
  deleted (deliveries are kept 90 days, events 365). The fix is to record fan-out on the event itself. Found
  during the codex review of this design; not fixed here.

## Tests

- Session, API key and SCIM token are each refused with the expected status and problem type on a suspended org.
- A non-member of a suspended org gets plain `forbidden`.
- A suspended org's API key is refused on `/cves` and `/whoami`.
- Invitation accept into a suspended org is refused and creates no membership.
- Site-admin routes (list, usage, patch) still work for a suspended org.
- Realtime, batch and EPSS evaluation produce no events for a suspended org's rule; the delivery worker cancels
  its pending delivery without sending, also when the org's delivery slots are full, and the cancellation keeps
  the attempt count and Slack chunk progress; the digest runner advances its due report without a delivery row.
- Unsuspend restores each credential path, evaluation and delivery.
