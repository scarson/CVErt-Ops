# Forms that follow the server, and focus that stays on the page

> **Date:** 2026-12-25
> **Commits:** on `claude/web-form-findings`

## What was built

| Feature | Files | Description |
|---|---|---|
| Earlier values can be put back | `useQueryForm.ts`, `RuleForm.vue`, `SavedSearchForm.vue` | After "changed elsewhere", the rule and saved search forms compare with the record they just read, as the report form does. Choosing the values the form was opened with is then a change, and is sent. The notice also names the name when a save would replace one changed elsewhere |
| A change whose answer was lost | `sendChange` in `useQueryForm.ts` | The rule and saved search forms read the record again. If all of it is saved, the record's page opens. Otherwise the form says `MAYBE_SAVED` and compares with what is stored. If the record cannot be read either, the next save sends every part that was sent before, so that the earlier values can be put back |
| A save is not overwritten by an earlier load | `useOrgResource.ts` | A load during which the page wrote what a save returned is dropped, and the record is loaded once more |
| "Deleted" only when it is known | `lib/watchlists.ts`, `WatchlistPicker.vue`, `WatchlistLinks.vue` | Beyond 1000 watchlists, one that was not loaded is named "Watchlist (1234abcd), name not loaded". The rule and report pages link to it, and the picker says that only the newest 1000 are listed |
| A session that cannot be renewed | `lib/api/client.ts` | The 401 carries a text that says what to do, in place of "unauthorized", wherever a page shows the server's text |
| Lost answers for SCIM | `SCIMConfigForm.vue`, `SCIMMappingDialog.vue`, `SCIMGroupsTable.vue`, `SCIMSettingsView.vue` | The forms say `MAYBE_SAVED` and load again. Fields that were not edited follow what was loaded |
| Focus after a dialog | `useReturnFocus.ts`, `GroupsView.vue`, `WatchlistListView.vue`, `MembersView.vue` | When the button that opened a dialog is gone, focus goes to the page's heading |
| Focus after a row is gone | `rememberFocus` in `lib/focus.ts` | Cancelling an invitation or removing a watchlist item moves focus to a heading. After a failure, it goes back to the button |
| One's own membership | `MembersView.vue`, `setOrgRole` and `removeOrg` in `stores/auth.ts` | After lowering one's own role, the admin controls, the invitations and the navigation entries go away at once. Users who remove themselves go on to another organization of theirs, or to the page that creates one |
| A role change whose answer was lost | `MembersView.vue` | The members are loaded again. They tell whether the role is stored, and the user's own role. If it is not stored, the page says `MAYBE_SAVED` |

## Key implementation decisions

- **The query editor is not reset by a conflict.** It reads its query once, so a query that was not edited stays as it was loaded, is compared with that, and is not sent. The name, the watchlists and the sharing follow the server when they were not edited.
- **The bound on watchlists stays at 50 pages of 20**, the API's largest page. More requests in a row would make the form slower for the few organizations that have more, and only the wording was wrong.
- **An expired session does not redirect by itself.** Elsewhere the app leads to the login page only when a page is loaded, with the address to return to. A redirect from a dialog would lose what was typed. A sign-in in another tab serves the open one too, so the save can be repeated.
- **One text for every refresh that fails**, because the client cannot tell an ended session from a refresh that got no answer.
- **The other list pages need no change for their first record.** Watchlists, channels, reports and members are created from a button in the header, which stays. Rules and saved searches are created on a page of their own. The same loss of focus followed a deletion in the group, watchlist and member lists, and is fixed with it.

- **A new name alone is sent without reading the record first**, so of two renames made at the same time the later one stays, without a notice. A name is short and easy to set again, and a rename while a rule is being scanned stays one request.
- **The pages with a text of their own keep it when the session has ended.** The members, groups, watchlist, CVE and admin pages say "Failed to load ..." for every failure. A reload leads to the login page.

## Gotchas discovered

- **`trackStored` has to know what the form sent itself.** After a lost answer, the server's value differs from the one that was loaded, and the form would report the user's own change as made elsewhere.

- **reka-ui gives focus back in a timeout after the dialog is gone**, to an element that may have left the page by then; `focus()` on it does nothing, and focus is on the body. `closeAutoFocus` is the place to step in.
- **A failed request for the invitations was already shown, with a retry**, so that needed no change.

## Quality checks

- **Frontend:** the whole Vitest suite (112 files, 2579 tests), lint, type-check and build passed
- **Tests checked by breaking the code:** 65 deliberate breaks in two rounds, one at a time. Nine went unseen at first: six have a test, two showed code that was not needed, which is removed, and one (`preventDefault` in `useReturnFocus.ts`) changes nothing while the opening button is off the page
- **Chromium against a real server** (Postgres, the Go server and the Vite dev server), with two sessions of one organization: 33 checks passed. Rules and searches changed elsewhere and put back, lost answers, an ended session with a sign-in in another tab, one's own role and membership, wrong passwords, and focus with the keyboard only
- **Chromium with made-up answers:** each change of the first round at 1280 and 375 px, light and dark
- **Not covered:** SCIM and organizations with more than 1000 watchlists against a real server, a screen reader, and browsers other than Chromium
