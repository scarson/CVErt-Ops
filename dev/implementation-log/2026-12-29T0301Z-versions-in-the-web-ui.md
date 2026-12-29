# Versions on watchlist items: the web UI

## What was built

Second slice of versions on watchlist items (`dev/deferred-features.md` section 20). It changes the SPA only.

- **Adding an item:** the dialog has an optional version for the ecosystems whose versions the API accepts. The field is absent for the others, and a version typed before the ecosystem was changed is not sent.
- **The list** shows the version after the package name. The remove buttons name their item, because two versions of a package are two rows.
- **A rule's matches** have a column with the watchlist items that match, for rules with watchlists. An item whose verdict is `cannot_evaluate` is marked "Not confirmed", with a sentence that says what this means.

## Decisions

- The column shows three items and the number of the others: a list can hold thousands of versions of one package. Confirmed items come first.
- The API reads the matching items at the time of the request, so a resolved match usually has none, and an item added after the rule fired is named too. The heading is therefore "Matching items now". When a rule gets other watchlists while its page is open, the matches load again.
- A version that is too long is refused at the field. The input does not stop at the limit, because a cut version is another version.
- The page asks for `expand=rule` only when the rule has watchlists, because the items are read for each event.
- The dialog has no field for a package URL. The API, `cvert` and the MCP tools take one; in the dialog the three parts are three fields.

## Not changed after the review

- Drupal's own Composer repository is not among the dialog's ecosystems, as before. A version on a Packagist item covers it.
- An item named `lodash 1.0` without a version reads like `lodash` at `1.0`. The registries concerned have no names with a space.
