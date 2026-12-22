# Saved search pages

> **Date:** 2026-12-22
> **Commits:** `96937161`.. on `claude/spa-saved-searches`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 8 (S1 to S4)

## What was built

| Feature | Files | Description |
|---|---|---|
| Routes and sidebar entry | `web/src/router/areas/savedSearches.ts` | `/saved-searches`, `/new`, `/:id`, `/:id/edit` |
| List | `web/src/views/savedSearches/SavedSearchListView.vue` | The caller's own and the shared searches; visibility filter in the URL |
| Search | `SavedSearchDetailView.vue`, `components/savedSearches/SavedSearchResults.vue` | The query in words, its results page by page, Edit and Delete |
| New and edit | `SavedSearchEditView.vue`, `components/savedSearches/SavedSearchForm.vue` | One form with the query editor; an edit sends only what changed |
| Who may change a search | `web/src/lib/savedSearches.ts` | `canModify`, the rule of `canModifySavedSearch` together with the route's minimum role |

## Key implementation decisions

- **A search is run only after it has loaded**: the results are a component of their own, mounted with the search. A search the caller cannot see costs one request, not two.
- **A stored query goes to the editor as it is**: narrowing it first would hide a member that does not belong there, and the search could then not be repaired.
- **An unchanged query is not checked before a save**, so a search whose stored query the server refuses can still be renamed or shared.
- **After an admin stops sharing another member's search, the page goes to the list**: the server then hides the search from the admin. The form says so before the save.
- **A refused query (422) offers Edit and not "Try again"**: running it again gives the same answer.
- **The list says when it holds 200 searches**: the API gives no more and does not say whether there are others.

## Gotchas discovered

- **A page of results can be empty while later ones are not**: `ExecuteDSLQuery` applies a regular expression to a page after reading it. The page then says that there are more pages, and Next stays enabled. "No CVE matches this search" is shown only for an empty first page without a next one.
- **A regular expression needs a condition that narrows it**, and a CVSS score does not count as one (`narrowingOps`, `internal/alert/dsl/validator.go`).
- **`git merge -F -` does not read standard input**, as `git commit -F -` does: it fails and leaves the tree unmerged.

## Quality checks

- **Frontend:** the whole Vitest suite, lint, type-check and build; results are in the pull request
- **Against a running server** (this branch's build, the app's own database role, the 71 CVEs of `testutil.NewCorpusDB`), with an owner and a member: create, three pages of results and back, share, rename and change by the owner, a regular expression with empty pages, a name conflict, stop sharing, an invalid stored query, filter, delete
- **Chromium with an invented API:** 18 states at 1280 and 375 px, 8 of them also with the light theme; no overflow and no console errors
