# Text limits, NUL characters and value limits of the rule language

> **Date:** 2026-12-25
> **Branch:** `claude/text-limits`

## What was built

| Feature | Files | Description |
|---|---|---|
| One rule for NUL characters in bodies | `internal/api/null_character.go`, `contract.go`, `scim_types.go`, `server.go` | `decodeJSON`, `decodeSCIMBody` and a huma middleware refuse a NUL character in any text or member name of a JSON body, at its member |
| Path and query | `internal/api/middleware_unstorable_text.go` | A NUL character or invalid UTF-8 gets 400. Cursors with a NUL character are invalid cursors |
| Table of text limits | `internal/api/text_limits.go` | One constant per kind of text, `maxLength` in the spec, 422 at the field. `web/src/lib/textLimits.ts` holds the numbers the forms need, and a test compares them with `openapi.json` |
| Value limits of the rule language | `internal/alert/dsl/field.go`, `validator.go`, `web/src/lib/alertRules/check.ts` | Text 1,000 or 255 characters, lists 10,000 or 1,000 items, 1,000 ecosystems per rule |
| A rule whose query the database refuses | `internal/alert/evaluator.go`, `internal/api/alert_rules.go` | The rule goes to `error` on every evaluation path and does not hold the batch cursor; its dry run answers 422 |
| Guard for new fields | `internal/api/text_fields_test.go` | Walks the request bodies of the spec: a text field without `maxLength` fails unless it is listed with a reason, and every field is sent a NUL character, a text over its limit and undecodable bytes |

## Key implementation decisions

- **Passwords may hold a NUL character.** They are only hashed or compared, so the text never reaches a column.
- **Three kinds of member check their own text:** the items of a version check (each is answered), the records of an ingest batch (cleaned as a feed's text is) and rule conditions (`rule.conditions[i]` messages of the DSL). The caller of `decodeJSON` names them.
- **A limit is for what a request sends.** PATCH compares with the stored value first, so a longer stored value does not block another field. The rule language does the same: `Validate` has the limits, `Compile` has none.
- **The limits of the rule language** were chosen from query times and memory on a full ingest. The three classes in `fieldSpec.valueLimits` follow how PostgreSQL evaluates each: a pattern on a long text, an array it hashes, an array it compares item by item. Ecosystem values count over the whole rule, because their cost does.
- **In the forms**, a description, a watchlist item and a search text stop at `maxlength`. An issuer URL, a client ID, a client secret and a webhook URL show a message instead: a pasted value that is cut without a word would be stored wrong.

## Gotchas discovered

- **`jsontext.Decoder.StackPointer` builds the whole pointer**, so a call per string costs time by depth times strings. The check asks for it once, for the text it reports, and keeps the top-level member's name itself.
- **`StackIndex` tells a member name from its value** by the parity of the object's length.
- **huma reads the body itself**, so a middleware that read it must hand on the same bytes and the same read error, or a body over the size limit no longer answers 413.
- **`maxlength` in a browser counts UTF-16 units**, the server counts code points: a form can stop earlier for emoji, never later.
- **`max_stack_depth` can be lowered per session to 100 kB**, which gives a test a query the database refuses without a large one.

## Quality checks

- **Go:** build, vet and golangci-lint of `internal/api`, `internal/alert`, `internal/store`, `internal/mcpserver` and `internal/apiclient` pass; the related tests pass; the whole suite runs in CI
- **Web:** all unit tests, lint, type-check and build pass
- **Deliberate breaks:** 28, each caught by a test. One was not at first (a NUL character in a search cursor, `internal/store/dsl_executor.go`) and has a test since
- **Browser:** the changed forms against the server and a database at 1280 and 390 px
