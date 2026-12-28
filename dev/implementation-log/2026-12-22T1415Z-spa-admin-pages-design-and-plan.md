# SPA admin pages: design and plan

Documents only. `dev/plans/2026-12-22-spa-admin-pages-design.md` designs the SPA pages for alert rules, notification channels (with a delivery log), scheduled reports, saved searches, SSO and SCIM. `dev/plans/2026-12-22-spa-admin-pages-plan.md` splits the work into a foundation pull request and slices that agents can build in parallel. PLAN.md §18 and §20.2 point to the design.

## Decisions

- Each area registers its routes and sidebar entries in its own module, which the foundation creates empty. So slices never edit the router or sidebar, and no link leads to an unbuilt page.
- The rule editor's fields and operators come from a file generated from the server's field registry, with a Go drift test and exhaustive TypeScript label tables, as the MCP rule reference already does.
- The condition builder shows a stored query only if it can write back exactly the same query. Everything else opens as JSON. There is no list of exceptions to maintain.
- Reports do not offer watchlists or an AI summary: the API stores both, and the digest uses neither.

## Gotchas

- A `PATCH` of an alert rule treats the presence of `logic`, `conditions` or `watchlist_ids` as a change and scans the corpus again, so a rename must send only the name.
- `test-channel` answers 502 with a result body and not a problem.
- `patch-sso` keeps the stored client secret when the issuer moves to another host. The foundation closes this (design section 11, G10).
- `navigator.clipboard` is undefined over plain HTTP.
- The login page has no SSO sign-in, so SSO can be configured and still needs its sign-in address passed around by hand (design section 12, question 1).

## Checks

No product code changed, so no test suite ran. The screenshot recipe in the plan's appendix was run as written against the Vite dev server. The API defects were found by reading the handlers and migrations and were not reproduced; the plan makes a failing test the first step for each one it fixes.
