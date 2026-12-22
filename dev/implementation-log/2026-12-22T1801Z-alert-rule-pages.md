# Alert rule pages

> **Date:** 2026-12-22
> **Commits:** `f24fb976`.. on `claude/spa-alert-rules` (contains `claude/spa-rule-query-editor`)
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 5 (R2.1 to R2.6)

## What was built

| Feature | Files | Description |
|---|---|---|
| Routes and sidebar entry | `web/src/router/areas/alertRules.ts` | `/alert-rules`, `/new`, `/:id`, `/:id/edit` |
| List | `web/src/views/alertRules/AlertRuleListView.vue` | Status filter in the URL, pages by cursor |
| Rule | `AlertRuleDetailView.vue`, `components/alertRules/{RuleMatches,RuleWatchlists,RuleStatusBadge}.vue` | The rule in words, activation, channels, matches; activate, disable, delete |
| Polling | `web/src/composables/useActivationPolling.ts` | Every 5 seconds for a minute, then every 15, only in a visible tab |
| New and edit | `AlertRuleEditView.vue`, `components/alertRules/{RuleForm,WatchlistPicker}.vue` | One form; an edit sends only what changed |
| Preview | `components/alertRules/DryRunPanel.vue` | Counts CVEs published in the last 1 to 365 days that match the draft |
| Watchlists | `web/src/lib/watchlists.ts` | Loads all pages; compares two selections |

## Key implementation decisions

- **The form is a component of its own (`RuleForm`)**, mounted with the rule's ID as its key once the rule is loaded. So no state has to be reset when the router keeps the page between two rules.
- **Views take the ID and the filter as route props**: a view that is being left does not see the next page's address and sends no request for it.
- **An unchanged query is not checked before a save**: a rule whose stored query the server now finds errors in can still be renamed.
- **The PATCH answer is shown before the rule is loaded again**, and loading it again overtakes a poll answered before the change.
- **The two 409s of an update differ only in their detail**: the page looks for "name already exists" to put the message at the name.
- **CVE links of the preview open a new tab**, so that following one does not lose the draft.

## Gotchas discovered

- **The free tier's 60 requests a minute are soon used up**: the rule page takes 4 or 5 requests to open. A scripted browser reached 429 in under a minute.
- **A rule is deleted softly**: its matches stay in the alert event feed, so the dialog does not say that they are deleted.

## Quality checks

- **Frontend:** 87 test files, 1588 tests passed; lint, type-check and build clean
- **Against a running server** (this branch's build, Postgres 18, 60 CVEs inserted by SQL): create, preview, activate, scan to its end, rename, change of the query, disable, duplicate name, delete with the typed name, filter, and a save while the organization is suspended
- **Chromium with an invented API:** 12 states at 1280 and 375 px, no overflow and no console errors
