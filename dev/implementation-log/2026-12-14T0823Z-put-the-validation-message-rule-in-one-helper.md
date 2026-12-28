# Put the validation-message rule in one helper

The two watchlist dialogs carried the same lines for choosing what to show on a
failed request. They are now `problemMessage(error, fallback)` in
`web/src/lib/api/problems.ts`: the `errors[].message` values on a 422, else
`detail`, else the fallback. The orchestrator asked for the shared helper with
the two dialogs as its only callers.

The helper's four cases were written first and failed with "problemMessage is
not a function". The dialog specs are unchanged in what they assert. The
`AddItemDialog` 422 fixture is now typed `satisfies` the schema's `ErrorModel`,
which requires `type`, so it gives `about:blank`; the server omits the member,
which means the same.

Whole web suite: 689 pass, the 685 before plus the four helper cases.
`type-check` first failed on the missing `type` in the typed fixtures and passes
with it.
