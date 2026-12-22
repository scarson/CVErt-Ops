# Org suspension: what it blocks — design

Date: 2026-12-13. Status: approved by Sam with the changes under Decisions.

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

Suspension freezes the org: nobody can read or change its data through the API, and the system sends nothing on
its behalf. Its alert rules keep being evaluated, so its alert history has no gap, but every fire is recorded with
delivery suppressed. It is reversible and deletes nothing beyond what the org's retention policy deletes anyway.

The check is made when a request is authorized or a worker loads its work, as for a disabled user. A request
that passed the check before the suspension committed runs to completion; no tokens are revoked.

### Requests

| Credential and route | Suspended org |
|---|---|
| Session (access-token cookie; a bearer credential is always an API key) on `/api/v1/orgs/{org_id}/...` | 403, problem type `urn:cvert:error:org_suspended`, for members of the org. A non-member still gets the plain 403 `forbidden`, so suspension is not disclosed to outsiders. |
| API key of the org, on any route (org routes, `/cves/*`, `/whoami`) | 403 `org_suspended`. An API key exists only to act for its org, so it is refused everywhere, not only on org routes. The check comes before the key-scope check, so a watch-scoped key of a suspended org gets `org_suspended`, not `key_scope`. |
| SCIM bearer token on `/api/v1/orgs/{org_id}/scim/v2/*` | 403 SCIM error, detail "organization is suspended" (SCIM error schema, as for a disabled SCIM config). |
| `POST /api/v1/auth/invitations/{token}/accept` for an invitation to the org | 403 `org_suspended`; no membership is created. An existing member re-accepting gets the same 403 in place of the usual no-op success. The invitation stays valid and can be accepted after unsuspend if it has not expired. |
| Sign-in (password, OAuth, OIDC through the org's SSO connection), MFA, refresh, logout, password reset | Unaffected. Sign-in is a user action, not an org action, and a user may belong to other orgs. |
| `GET /auth/me`, `GET /whoami` (session) | Unaffected; each org entry gains `suspended: true/false` so the SPA can show the state. |
| Session on `/cves/*` | Unaffected (global corpus, user identity). |
| `POST /api/v1/orgs` (create org) | Unaffected. |
| Site-admin routes `/api/v1/admin/*` | Unaffected, including usage, deliveries list and retry, and unsuspend itself. |

### Background work

| Worker | Suspended org |
|---|---|
| Alert evaluation: realtime, batch and EPSS | The org's rules are evaluated as usual. `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` return each rule with its org's suspension flag, and for a suspended org's rule the evaluator records matches the way an activation scan does: new events are inserted, and resolved ones reopened, with `suppress_delivery = true` and no fan-out. Resolutions are recorded as usual, but no resolution notification is fanned out for a suspended org. So the alert list and alert-event feed show everything that happened during the suspension, and nothing is sent for it, then or after unsuspend. An event recorded while suspended keeps `suppress_delivery = true` after unsuspend, so its later resolution sends no notification either, as for an activation-scan event. |
| Activation scans already queued (a rule created, edited or re-enabled before the suspension) | Run normally; they already record with `suppress_delivery = true`. They let the rule reach `active`. No new scan can be queued while suspended, since rule creation and editing are refused. |
| Notification delivery worker | Does not claim a suspended org's deliveries: `ClaimPendingDeliveries` leaves out rows whose org is suspended, so they stay `pending` and are sent after unsuspend. This holds every source of pending rows: deliveries queued before the suspension (open debounce batches, retries waiting out their backoff), orphan-recovery fan-out of events from before the suspension, and a site-admin retry. Evaluation creates no new deliveries for a suspended org, and orphan recovery (`OrphanedAlertEvents`) leaves a suspended org's events alone, since fanning an event out again would append it to a held open batch on every pass. After unsuspend, recovery also leaves out an event the CVE has fired past at a newer material hash: recovery builds its payload from the CVE's current row, which would send a version recorded with delivery suppressed during the suspension. A claim already taken when the suspension commits finishes that attempt; a Slack delivery released mid-send resumes after unsuspend from its recorded chunk progress. |
| Scheduled reports (digests) | A due report of a suspended org is advanced to its next slot without being sent, in the same transaction as the claim: `last_run_at` moves to the skipped run's cursor and the sent-version list is emptied. The first digest after unsuspend covers changes since the last skipped run, with the usual 2-minute re-scan overlap before that cursor (`digestRescanWindow`): **no backfill digest**. The check is made when the digest runner claims a due report, and the runner ticks every 60 seconds, so a report that comes due less than a tick before the org is unsuspended can still be sent; this is accepted. |
| Retention cleanup | Applies the org's retention policy as usual, except that delivery cleanup deletes only finished deliveries, for every org: a `pending` or `processing` delivery is still to be sent, and a held one can be older than the delivery retention window (90 days by default). |
| Feed ingestion, EPSS, search reindex | Unaffected (global corpus). |

### Unsuspend

`suspended_at = NULL` restores every path above on the next request or worker cycle. Held deliveries are sent;
nothing else is sent for the suspension period.

What the admin UI's suspend confirmation states:

- Alerts raised during the suspension are in the org's alert list, but no notification is sent for them, then or
  after unsuspend.
- Notifications that were pending when the org was suspended are held and sent after unsuspend, however old.
- Scheduled reports due during the suspension are skipped; no catch-up digest is sent.

## Decisions

Sam approved the design on 2026-12-13 ("lgtm, get it going"), with one change and three decisions:

- **Change: evaluate and suppress, do not skip.** The batch and EPSS cursors are global, so skipping a suspended
  org's rules would leave a silent, permanent hole in its alert history. Its rules are evaluated and every fire
  is recorded with `suppress_delivery = true`, as activation scans already do. If a later triage plan adds a
  `suppression_reason` column, `suspended` becomes one of its values; no column is added now.

1. **Pending deliveries:** held and sent after unsuspend, not cancelled. The self-review and codex design review
   had preferred cancelling at claim time, for three reasons: held alerts can be weeks old when they are sent,
   the claim query reads past the held rows on every cycle, and replay already restores a cancelled delivery the
   org still wants. Sam chose holding.
2. **API keys on global routes:** refused on every route, including `/cves`, in `tryAPIKeyAuth`.
3. **Backfill:** none, for alerts and digests. Skipped digest slots move on without sending.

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
- Workers: `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` join `organizations` and return each
  rule's `org_suspended`, which the evaluator passes as its suppress-delivery flag; `ClaimPendingDeliveries` leaves
  out rows of suspended orgs; the digest runner reads the org's suspension under a share lock with the claimed
  report and advances without sending.
- SPA: the org switcher marks suspended orgs, a banner explains a suspended active org, and the admin suspend
  toggle asks for confirmation and states the consequences above. Each org-scoped response updates the session's
  copy of that membership (a 403 `org_suspended` marks the org suspended, a success marks it not), seen after any
  token refresh, so a suspension or unsuspension after sign-in shows; the admin toggle updates the admin's own
  membership directly. The invitation page shows the suspension instead of its email-mismatch message. An `org_suspended` problem's detail reads "This
  organization is suspended. Contact your site administrator."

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
- **Done** (implemented on branch `claude/alert-fanout-impl-7f13e9` by
  `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, alert fan-out recorded on the event: each fire
  stores its delivery payload on the event, fan-out claims it with its deliveries, and recovery sends only owed
  payloads). Orphan recovery (`OrphanedAlertEvents`) recognizes a fanned-out event only by a delivery whose `created_at` is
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
- Realtime, batch and EPSS evaluation record a suspended org's matches with `suppress_delivery = true` and fan
  nothing out, and a resolution during the suspension fans out no resolution notification; the delivery worker
  leaves its pending delivery pending and unsent, and sends it after unsuspend; the digest runner advances its due
  report without a delivery row.
- Unsuspend restores each credential path, evaluation and delivery.
