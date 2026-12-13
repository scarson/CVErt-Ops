# Org suspension: codex review round 2

Codex (`gpt-6.3-astra`, high) reviewed PR #305 at 51250fc2. Seven findings, all fixed.

## What was built

| Finding | Fix |
|---|---|
| Retention could delete a delivery an admin retried to pending while cleanup waited on its lock | The `DELETE` in `CleanupNotificationDeliveries` repeats the status check; lock-wait regression test |
| The SPA's suspension middleware ran before the token-refresh retry and missed its 403 | `orgAccessMiddleware` is registered before `refreshMiddleware` (openapi-fetch runs response middleware in reverse order) |
| The banner stayed after another admin unsuspended the org | Each org-scoped response updates the membership: 403 `org_suspended` sets it suspended, a success clears it |
| An existing member re-accepting an invitation got 200 from a suspended org | The idempotency check reads `GetOrgMemberRoleAndStatus` and refuses a suspended org |
| The evaluator test refired at a new hash, so the suppressed reopen path was untested | The CVE returns to its first score: same event, `times_fired` +1, `feed_seq` advanced, still suppressed; its resolution after unsuspend sends nothing |
| The EPSS test did not show restoration | Unsuspends and checks a new EPSS match queues an alert |
| Design and OpenAPI wording | Sessions are cookie-only; the bearer scheme and `/whoami` state that `org_suspended` comes before `key_scope` |

## Gotchas discovered

- **openapi-fetch runs `onResponse` middleware in reverse registration order** — a middleware that must see the
  response after the refresh middleware's retry has to be registered before it.

## Quality checks

- **Tests:** targeted suites in `internal/api`, `internal/alert`, `internal/store`, `internal/retention` pass; SPA
  type-check, lint and 681 unit tests pass.
