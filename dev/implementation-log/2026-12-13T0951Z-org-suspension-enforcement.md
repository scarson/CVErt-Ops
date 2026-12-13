# Org suspension enforcement

Design: `dev/plans/2026-12-13-org-suspension-design.md` (what a suspended org's credentials and workers may do,
reviewed by a self-review and one codex design round, then approved by Sam with evaluate-and-suppress and held
deliveries).

## What was built

| Area | Behaviour for a suspended org |
|---|---|
| Org routes (`RequireOrgRole`) | Members' sessions and API keys get 403 `urn:cvert:error:org_suspended`; non-members still get a plain 403 |
| API key auth (`tryAPIKeyAuth`) | The org's keys are refused on every route, including `/cves` and `/whoami`, before `last_used_at` is updated |
| SCIM (`requireSCIMAuth`) | A valid token gets a 403 SCIM error "organization is suspended"; an invalid token still gets 401 |
| Invitation accept | Refused with 403 `org_suspended` and no membership, checked under a share lock on the org row |
| `/whoami`, `/auth/me` | Each org entry carries `suspended` |
| Alert evaluation | Rules are evaluated as usual; fires are recorded with `suppress_delivery = true` and no fan-out, and resolutions send no notification |
| Delivery worker | `ClaimPendingDeliveries` leaves out the org's rows, so they stay pending and are sent after unsuspend |
| Digest runner | A due report is advanced past the run without inserting deliveries |
| SPA | Org switcher marks suspended orgs, a banner explains a suspended active org, the admin suspend asks for confirmation |

## Key implementation decisions

- **Suspension read with the existing credential lookups** — the member, API key and SCIM token queries join
  `organizations` and return `org_suspended`, so no request gains a query.
- **Suspended evaluation reuses the activation-scan path** — `evaluateRule`'s suppress-delivery mode already
  records events and reopens resolved ones with `suppress_delivery = true` in one transaction; it now also skips
  the resolution fan-out, and the active-rule lists carry each rule's org suspension
  (`store.ActiveRuleRow`) so the evaluator passes it as that flag.
- **`ClaimPendingDeliveries` checks suspension in a `NOT EXISTS` subquery, not a join** — the claim is
  `FOR UPDATE SKIP LOCKED`; a join would lock the organization rows too.
- **Held, not cancelled, deliveries** — Sam's decision. The design reviews preferred cancelling (held alerts can
  be old when sent, and the claim reads past held rows every cycle); an earlier commit on this branch cancelled
  them and was replaced.
- **`GetOrgSuspendedForShare` serves both invitation accept and the digest run** — `FOR SHARE` conflicts with
  the suspend `UPDATE`, so a suspend cannot commit between the check and the end of the transaction.

## Gotchas discovered

- **`suspended` is a required field in the generated SPA types** — a Go `bool` without `omitempty` is required
  in the OpenAPI schema, so every SPA test fixture that builds an org entry needed `suspended: false`.
- **Orphan recovery re-fans events independently of suspension** — it recognizes a fanned-out event only by a
  delivery created at most one minute before the event's `last_fired_at`, so a long debounce batch or a
  delivery removed by retention makes an open event look orphaned. Recorded in the design as a follow-up; not
  fixed here.

## Quality checks

- **go build ./...:** clean
- **golangci-lint:** 0 issues
- **Tests:** targeted suspension tests in `internal/api`, `internal/alert` and `internal/notify` pass, with the
  RBAC, SCIM, whoami, invitation and OpenAPI tests; SPA type-check, lint and 673 unit tests pass
