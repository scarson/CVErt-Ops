# Forms that follow the server, and focus that stays on the page

> **Date:** 2026-12-25
> **Commits:** on `claude/web-form-findings`

## What was built

| Feature | Files | Description |
|---|---|---|
| Earlier values can be put back | `useQueryForm.ts`, `RuleForm.vue`, `SavedSearchForm.vue` | After "changed elsewhere", the rule and saved search forms compare with the record they just read, as the report form does. Choosing the values the form was opened with is then a change, and is sent |
| A save is not overwritten by an earlier load | `useOrgResource.ts` | A load during which the page wrote what a save returned is dropped, and the record is loaded once more |
| "Deleted" only when it is known | `lib/watchlists.ts`, `WatchlistPicker.vue`, `WatchlistLinks.vue` | Beyond 1000 watchlists, one that was not loaded is named "Watchlist (1234abcd), name not loaded". The rule and report pages link to it, and the picker says that only the newest 1000 are listed |
| A session that cannot be renewed | `lib/api/client.ts` | The 401 carries a text that says what to do, in place of "unauthorized", in dialogs and on pages alike |
| Lost answers for SCIM | `SCIMConfigForm.vue`, `SCIMMappingDialog.vue`, `SCIMGroupsTable.vue`, `SCIMSettingsView.vue` | The forms say `MAYBE_SAVED` and load again. Fields that were not edited follow what was loaded |
| Focus after a dialog | `useReturnFocus.ts`, `GroupsView.vue`, `WatchlistListView.vue`, `MembersView.vue` | When the button that opened a dialog is gone, focus goes to the page's heading |
| Lowering one's own role | `MembersView.vue`, `setOrgRole` in `stores/auth.ts` | The admin controls and the invitations go away at once, as do the navigation entries |

## Key implementation decisions

- **The query editor is not reset by a conflict.** It reads its query once, so a query that was not edited stays as it was loaded, is compared with that, and is not sent. The name, the watchlists and the sharing follow the server when they were not edited.
- **The bound on watchlists stays at 50 pages of 20**, the API's largest page. More requests in a row would make the form slower for the few organizations that have more, and only the wording was wrong.
- **An expired session does not redirect by itself.** Elsewhere the app leads to the login page only when a page is loaded, with the address to return to. A redirect from a dialog would lose what was typed. A sign-in in another tab serves the open one too, so the save can be repeated.
- **One text for every refresh that fails**, because the client cannot tell an ended session from a refresh that got no answer.
- **The other list pages need no change for their first record.** Watchlists, channels, reports and members are created from a button in the header, which stays. Rules and saved searches are created on a page of their own. The same loss of focus followed a deletion in the group, watchlist and member lists, and is fixed with it.

## Gotchas discovered

- **reka-ui gives focus back in a timeout after the dialog is gone**, to an element that may have left the page by then; `focus()` on it does nothing, and focus is on the body. `closeAutoFocus` is the place to step in.
- **A failed request for the invitations was already shown, with a retry**, so that needed no change.

## Quality checks

- **Frontend:** the whole Vitest suite (112 files, 2548 tests), lint, type-check and build passed
- **Tests checked by breaking the code:** 35 deliberate breaks, one at a time. Four went unseen at first: two have a test, one showed that a watcher option was not needed, and the fourth (`preventDefault` in `useReturnFocus.ts`) changes nothing while the opening button is off the page
- **Chromium, with the API's answers made up in the browser:** each change at 1280 and 375 px, light and dark; the focus cases with the keyboard only; a save repeated after a sign-in in another tab
- **Not covered:** a real server, a screen reader, and browsers other than Chromium
