# Unsaved input and lost answers in the list forms

> **Date:** 2026-12-22
> **Commits:** on `claude/list-form-safety`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-design.md` (the two rows about unsaved changes and lost answers)

## What was built

| Feature | Files | Description |
|---|---|---|
| Question before input is lost | `CreateWatchlistDialog.vue`, `AddItemDialog.vue`, `WatchlistDetailView.vue`, `GroupDialog.vue`, `InviteMemberDialog.vue`, `SCIMConfigForm.vue`, `SCIMMappingDialog.vue`, `CreateOrgView.vue` | The forms use `useUnsavedChanges`. An untouched one closes without a question |
| Lost answers | The dialogs above, `GroupMembersDialog.vue`, `SCIMSettingsView.vue`, the list views | The text says that it may have worked and what to check, and the list on the page is loaded again |
| A failed watchlist edit keeps its input | `WatchlistDetailView.vue` | The fields stay open with what was typed, and the server's reason is shown. Without an answer the watchlist is read again, and the fields close when the changes are stored |
| No second organization | `CreateOrgView.vue`, `addCreatedOrg` in `stores/auth.ts` | After a lost answer the page looks for the organization and opens it, also before another try. A created one opens when the memberships do not load after it |
| A delete of what is gone | `WatchlistListView.vue`, `WatchlistDetailView.vue`, `GroupsView.vue`, `MembersView.vue` | A 404 removes the row, as the other pages do |
| A page for each watchlist | `router/index.ts` | A step in the browser's history from one watchlist to another makes a page of its own |
| `mayClose` | `composables/useUnsavedChanges.ts` | Asks about one form only |
| `unconfirmed` | `composables/useFormSave.ts` | The text for a request without an answer |

## Key implementation decisions

- **A dialog that closes asks only about its own form.** The page behind it can hold another form with changes (SCIM settings, the watchlist's name), and that one stays.
- **A form that creates something has changes once text was typed.** A chosen role or ecosystem alone is one click to choose again.
- **The question goes away when the save behind it finishes and nothing is left to lose.** These dialogs stay mounted between openings, so they cannot use `release`, which ends the watch for good.
- **The text depends on what a repeat does.** The server refuses a second watchlist, group, pending invitation or watchlist item. It would make a second organization, since names are not unique, so the page tells its organization from an earlier one of the same name by its ID. A repeated token rotation makes another token, which is the way to see one. Adding or removing a group member, and every PATCH, can be repeated.
- **For a watchlist item the text says to add it again**, not to look for it: items are listed by ID, a page at a time, so it can be there and not be on screen.
- **Group members have nothing to ask about**: choosing a member sends the request at once.
- **Items that are loaded again replace a later page still on its way**, and an item added meanwhile loads them once more, so no row is lost or shown twice. An item removed on the page is never listed again by an answer from before the removal.
- **After a first reload, each added or removed item has the number of items loaded again**: the number that came with the reload may or may not include the change. A failed load of the number keeps the page, which can hold a name being edited.
- **The group list keeps its rows while it loads again**, because keyboard focus returns to the row's button when the dialog closes.

## Gotchas discovered

- **A `key` among a route's `props` remounts its page**: vue-router passes the props to the render function of the page, where Vue reads the key.
- **vue-router undoes each refused Back on its own.** Three quick ones leave a history event that it takes for another Back, hence the second question. Refusing the later ones at once does not help: the router then takes the first for superseded, and "Discard changes" would do nothing.
- **The icons of icon-only buttons in the organization pages need no change**: lucide hides them by default, and the rendered pages confirm it.

## Quality checks

- **Frontend:** the whole Vitest suite (111 files, 2483 tests), lint, type-check and build passed
- **Tests checked by breaking the code:** 36 deliberate breaks, one at a time. Four went unseen at first; three have a test, and the fourth (`release` in `CreateOrgView.vue`) changes nothing, because the form stops counting once the created organization is the active one
- **Chromium against a real server and database:** each form with a refusal, a success and an answer that never arrived, at 1280 and 375 px, light and dark; a repeat after each lost answer; the viewer role; Escape, a click outside, Cancel, keyboard focus, an org switch and an expired session
- **Not covered:** a screen reader, and browsers other than Chromium
