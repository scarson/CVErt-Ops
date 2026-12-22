# Alert rule pages

> **Date:** 2026-12-22
> **Commits:** `f24fb976`.. on `claude/spa-alert-rules`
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
| Watchlists | `web/src/lib/watchlists.ts` | Loads pages until the wanted watchlists are found, or all; compares two selections |

## Key implementation decisions

- **The form is a component of its own (`RuleForm`)**, mounted with the rule's ID as its key once the rule is loaded. So no state has to be reset when the router keeps the page between two rules.
- **Views take the ID and the filter as route props**: a view that is being left does not see the next page's address and sends no request for it.
- **An unchanged query is not checked before a save**: a rule whose stored query the server now finds errors in can still be renamed.
- **The PATCH answer is shown at once.** The rule is loaded again only if it was activating, to overtake a poll answered before the change.
- **A save that changes the query or the watchlists loads the rule first.** The API takes the last write without a precondition, so the form tells the user once of each change made elsewhere to the same part. A change between that request and the save is still replaced.
- **The editor's check gets one selected watchlist, not all**: the server only looks at whether there are any, so ticking more sends no request.
- **The two 409s of an update differ only in their detail**: the page looks for "name already exists" to put the message at the name.
- **CVE links of the preview open a new tab**, so that following one does not lose the draft.

- **`RuleForm` does not use `useFormSave`**: that sends every 409 to one field, keeps no problem for the query editor's own messages, and enables the form again before the page changes.

## Gotchas discovered

- **The free tier's 60 requests a minute are soon used up**: the burst is 10, refilled at one a second, and the rule page takes 4 requests to open, plus one for each page of watchlists on a rule that has some. Renaming a rule soon after opening its form still reached 429.
- **A rule whose watchlists are all deleted stays active and matches nothing**: the rule page says so.
- **`error` has two causes**: a failed scan, and stored conditions that do not compile. The API does not say which.
- **A CVE can have several open matches**: a material change that still matches makes another alert event.
- **Visually hidden text lengthened the document**: `main` scrolls but was not positioned, so `sr-only` text below the window made a second scroll area.
- **A rule is deleted softly**: its matches stay in the alert event feed, so the dialog does not say that they are deleted.

## Quality checks

- **Frontend:** 91 test files, 1777 tests passed; lint, type-check and build clean
- **Against a running server** (Postgres 18, 131 CVEs from the golden corpus and the ingest path, Chromium): create, preview, activate, scan to its end, rename, change of the query, disable, duplicate name, delete, filter; 25 watchlists over two pages, deleted watchlists, channel binding, four pages of matches, the error status, a rule changed elsewhere during an edit, the roles viewer, member and admin, a suspended organization
- **Contrast and width:** the list, rule and form in light and dark mode at 1280 and 375 px: all text at least 4.5:1, no horizontal overflow
