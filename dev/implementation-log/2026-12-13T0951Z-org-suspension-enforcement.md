# Org suspension enforcement

Design: `dev/plans/2026-12-13-org-suspension-design.md` (what a suspended org's credentials and workers may do,
reviewed by a self-review and one codex design round before implementation).

## What was built

| Area | Behaviour for a suspended org |
|---|---|
| Org routes (`RequireOrgRole`) | Members' sessions and API keys get 403 `urn:cvert:error:org_suspended`; non-members still get a plain 403 |
| API key auth (`tryAPIKeyAuth`) | The org's keys are refused on every route, including `/cves` and `/whoami`, before `last_used_at` is updated |
| SCIM (`requireSCIMAuth`) | A valid token gets a 403 SCIM error "organization is suspended"; an invalid token still gets 401 |
| Invitation accept | Refused with 403 `org_suspended` and no membership, checked under a share lock on the org row |
| `/whoami`, `/auth/me` | Each org entry carries `suspended` |
| Alert evaluation | `ListActiveRulesForEvaluation` and `ListActiveRulesForEPSS` leave out the org's rules |
| Delivery worker | `runClaim` cancels the org's claimed deliveries before taking the org's slot, keeping attempt count and chunk progress |
| Digest runner | A due report is advanced past the run without inserting deliveries |
| SPA | Org switcher marks suspended orgs, a banner explains a suspended active org, the admin suspend asks for confirmation |

## Key implementation decisions

- **Suspension read with the existing credential lookups** — the member, API key and SCIM token queries join
  `organizations` and return `org_suspended`, so no request gains a query.
- **`ClaimPendingDeliveries` reads suspension in a subquery, not a join** — the claim is `FOR UPDATE SKIP
  LOCKED`; a join would lock the organization rows too.
- **Cancel, not hold, a suspended org's deliveries** — holding would send stale alerts on unsuspend and keep the
  held rows in every claim scan. Cancelled deliveries can be replayed by the org after unsuspend.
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
