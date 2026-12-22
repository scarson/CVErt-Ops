# Teams messages, weekly digests and watchlist-scoped digests: design and plan

Documents only. `dev/plans/2026-12-22-teams-channels-and-digests-design.md` holds the design, with the Microsoft pages it rests on and their dates. `dev/plans/2026-12-22-teams-channels-and-digests-plan.md` splits the work into five pull requests. PLAN.md §18 points to the design. Both are written against the alert fan-out branch, which changes `internal/notify` and is not on `dev`.

## Decisions

- Teams is a webhook `format`, not a channel type. It posts one Adaptive Card per message to a Teams workflow. Feed text goes only into `RichTextBlock` runs, which do not read Markdown.
- A 2xx from a workflow means that the request was accepted. A failure to post the card cannot be seen, so the channel test says so and the size and pace limits are kept before sending.
- Weekly digests add `frequency` and `weekday`. One function computes the next run from the stored schedule and not from the previous instant.
- Watchlist scope reuses the match conditions of alert rules in a statement shaped for thousands of CVEs. The alert matcher itself is too slow for a week of changes.

The design's section 9 lists the decisions for Sam to review. None blocks the work.

## Gotchas

- A daily report at 02:30 New York time moves to 01:30 at the spring clock change and stays there, because the next run is the previous instant plus a day.
- Deleting a watchlist leaves its items live, so alert rules keep matching them.
- A CPE item is used as a `LIKE` pattern, so `g\+\+` never matches and `_` matches any character.
- 200 runes of emoji per description pass a limit counted in UTF-8 bytes and fail the same limit in UTF-16.
- `{{DATE(…)}}` in a card is replaced by the Adaptive Cards renderer, also inside a `TextRun`.

## Checks

No product code changed, so no test suite ran. Scratch programs checked the next-run algorithm, the migration on PostgreSQL 18, the email headers, the card's size and its rendering with the `adaptivecards` npm package. The digest statement was measured on a synthetic corpus of a million CVEs, on a loaded machine. Nothing was sent to a real Teams workflow.
