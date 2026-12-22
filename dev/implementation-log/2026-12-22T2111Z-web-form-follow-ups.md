# Follow-ups to the pages of the web app

> **Date:** 2026-12-22
> **Commits:** `07ced449`.. on `claude/web-form-follow-ups`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-design.md` (what its pages left open)

## What was built

| Feature | Files | Description |
|---|---|---|
| Shared form steps | `web/src/composables/useQueryForm.ts` | What the rule and the saved search form have in common: checks before a save, conditions changed elsewhere, a save whose answer was lost |
| Question before changes are lost | `composables/useUnsavedChanges.ts`, `components/UnsavedChangesDialog.vue` | One question for rules, saved searches, channels, reports, the SSO connection and its domains |
| Lost answer to enable or disable | `views/alertRules/AlertRuleDetailView.vue` | The page loads the rule again and shows what is true |
| Links to channels | `components/ChannelBindings.vue` | From a rule or report to the page of each channel |
| Severity colors | `lib/severity.ts` | One place for badges and score texts, each at least 4.5:1 in both themes |
| Time limit, refused requests | `lib/api/transport.ts`, `lib/api/rateLimit.ts` | 60 seconds for each request; the wait of a 429 in words; one repeat of a refused GET |
| Smaller fixes | `UserMenu.vue`, `MembersView.vue`, `SavedSearchResults.vue` | A long email address stays in the sidebar; invitations that do not load are reported; conditions and results of a saved search belong together |

## Key implementation decisions

- **The question is asked by a module, not by each page**: forms are also in dialogs, and an address can change without the page being left. A form says whether it has changes; the router, Cancel buttons, dialogs and the org switcher ask before they go on.
- **Changes count only while the org that the form was opened in is active.** So a sign-out, the end of a session or an org that changed under the page is never held up. Choosing another org asks before the switch, because nothing could be kept after it.
- **A saved form is released before its page or dialog closes.** Until then a failed save still counts as unsaved.
- **The two forms differed in small ways, and each kept the safer one**: a lost answer to a create says that the record may be there; nothing is sent after the page was left; conditions changed elsewhere are told even if an earlier save read them.
- **One time limit of 60 seconds, body included, as in the Go client** (`internal/apiclient`). The server's own limits are 14 seconds for a statement, 10 for a dry run and 30 for an AI call or a version check. A request over it becomes a 504, which `isUnconfirmed` already reads as "no answer came back".
- **Refused GETs take turns, `Retry-After` apart, for the whole tab**, since that is how fast the server has room again. A turn more than 5 seconds away is not taken, so twelve requests refused at once send five more over five seconds. No request is repeated twice, and no write at all.
- **Every page turned in a saved search loads the search again, after the results.** Its answer to a run names no version. This costs one request for each page.

## Gotchas discovered

- **`afterEach` of vue-router also runs for a cancelled navigation**, with a `failure`. The page title and focus must not change then.
- **Dialogs with the same z-index stack in the order they are rendered.** The question is rendered only while it is asked, or it lies under the dialog it is about.
- **An open dialog keeps keyboard focus**, so the answer is given only after the question has left the screen. Otherwise the heading of the next page does not get focus.
- **`truncate` needs a width to cut at**: in a column with `items-start`, a text is as wide as it wants to be.
- **lucide icons are hidden from screen readers by default** (`aria-hidden`), unless they get a label, a role or a title.

## Quality checks

- **Frontend:** the whole Vitest suite (2362 tests), lint, type-check and build passed after `dev` was merged
- **Chromium with an invented API:** the changed pages at 1280 and 375 px, dark and light; Back, reload, org switch, sign-out, dialogs over dialogs, a repeated and an abandoned request, and a request that hangs
- **Not run against a server**
