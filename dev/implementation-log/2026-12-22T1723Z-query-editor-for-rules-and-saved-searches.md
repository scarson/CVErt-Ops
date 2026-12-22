# Query editor for alert rules and saved searches

> **Date:** 2026-12-22
> **Commits:** `cd7cffc7`.. on `claude/spa-rule-query-editor`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 4 (R1.1 to R1.4)

## What was built

| Feature | Files | Description |
|---|---|---|
| Words | `web/src/lib/alertRules/{labels,describe}.ts` | Labels for every field and operator of the generated vocabulary, and a stored condition as a sentence |
| Drafts | `web/src/lib/alertRules/draft.ts` | The text being edited, and its way to and from the API's query. A query the builder would change is refused with the condition and a reason |
| Messages | `web/src/lib/alertRules/messages.ts` | Gives a message, which the server locates by index, to the condition with that key |
| Checks | `web/src/composables/useQueryValidation.ts` | Asks `validate-alert-rule` 500 ms after the last change; tells an invalid query from a check that failed |
| Builder | `web/src/components/alertRules/{ConditionBuilder,ConditionRow,ValueEditor,EcosystemPicker,EcosystemListEditor}.vue` | One row per condition, with the control its field and operator need |
| Editor | `web/src/components/alertRules/QueryEditor.vue` | The builder and the JSON view over one query. The only component the pages import |

## Key implementation decisions

- **An error blocks saving only while it is on screen**: a message whose condition has been removed, or is about another field by now, is neither shown nor counted. So a blocked Save always has something to focus. The next check decides again half a second later.
- **Messages of a failed save do not block**: the server judges every save, and a message that only an edit could clear might lock the page.
- **The draft comes back from an unedited JSON view as it was**, unfinished conditions included. In the JSON an unfinished number or yes-or-no is `null`, which the API refuses.
- **`useQueryValidation` names the query its messages are about**, and the editor keeps each query's condition keys in a `WeakMap`. An equal query, as after a change of view, is not sent again.
- **Dates have their own words for the comparisons** ("is after" for `gt`), beside the one label per operator.
- **The JSON view refuses a member given twice in one object** (`repeatedMember` in `draft.ts`), at any depth and also when one of the two is written with an escape. `JSON.parse` keeps the last one, and the API, which refuses such an object, would never see it.
- **The check follows the active org**: a change of org aborts the request under way and checks again.
- **`EcosystemPicker` is a file of its own**, used for one ecosystem and for adding to a list.
- **The builder's layout follows its own width** (container queries), not the window's: a page may put a panel beside it.

## Gotchas discovered

- **`v-model` on `type="number"` gives a number**. Handing its text back while "1.0" is typed would rewrite the input, so the editor passes the number and keeps the text only in the draft.
- **jsdom gives `datetime-local` values a fraction of a second**, and browsers leave out seconds that are zero. The editor accepts both.
- **reka-ui puts every tab panel in the tab order**. The panels start with a control, so the editor takes them out.
- **A live region that keeps its text is not read out again**, so the announcement of a removal ends with the number of conditions left. One whose text changes with every key is read out with every key, so messages about the JSON text wait for a pause.
- **A date picker cannot hold the year 0** and is blank for it; such a date is edited as text.
- **`tsconfig` has no ES2023 array methods** (`with`, `toSpliced`).

## Quality checks

- **Frontend:** 80 test files, 1462 tests passed; lint, type-check and build clean
- **Fake field in `vocabulary.gen.ts`:** `npm run type-check` fails in `labels.ts`, `draft.ts`, `describe.ts` and `ConditionRow.vue`; undone
- **Against the Go parser:** 150,000 generated queries, 135,000 of them distinct (odd numbers, dates, escapes, control characters, lists, unknown and repeated members), each opened and given back. `dsl.Compile` gave the same SQL, arguments and patterns for the 71,344 that the API accepts, and the API still refused every one that it refuses. The generator is not kept
- **Chromium, opened queries:** 8,000 of them with one condition showed the value they hold, and the editor emitted the query it was given
- **Chromium:** the editor alone on a scratch page with an invented API: dates and numbers typed by keyboard, tabs by arrow keys, a refused switch, and the layout at 1280, 700 and 375 px
