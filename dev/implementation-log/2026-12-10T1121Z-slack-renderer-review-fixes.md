# Slack renderer review fixes

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.2 (rendering alerts, resolutions and digests as Slack messages)

## What was built

| Fix | Files | Description |
|---|---|---|
| Single-line feed fields stay on one line | `internal/notify/slack.go` | `replaceHiddenRunes(s, keepNewlines)` replaces every control character, format character (Unicode Cf: bidirectional overrides and isolates, zero-width characters) and line or paragraph separator with a space. It runs before truncation on the CVE ID, the severity, the reason and the rule or report name; the description keeps `\n`. A severity such as `x\n:rotating_light: CISA KEV` drew a line that looked like the real KEV marker, and U+202E reordered the scores after it. |
| Unrecognised severity in a code span | `internal/notify/slack.go` | Shown as ``:white_circle: `value` ``, with backticks in the value replaced by `'`. Without a newline, a severity of `:rotating_light: CISA KEV` still drew the KEV emoji on the details line; Slack shows emoji codes literally inside a code span. |
| Header holds the title as written | `internal/notify/slack.go` | `slackHeading` returns the plain_text header (title not escaped) and the fallback `text` (title escaped). |
| Limits counted in UTF-16 units | `internal/notify/slack.go` | `slackLen` counts UTF-16 code units, never fewer than runes, so the 150 header limit and the 3,000 section and context limits hold by either count. A 500-emoji rule name is cut to 67 emoji. |
| Digest remainder link | `internal/notify/slack.go` | The "more CVEs not shown" line drops its link when the link would take it over 3,000, as a CVE section does. |
| Base URL in link targets | `internal/notify/slack.go` | `slackLinkTarget` percent-encodes `\|` (`%7C`) and spaces (`%20`) before escaping, so an operator's URL cannot end the link target early. |
| Severity comparison | `internal/notify/slack.go` | Compared after trimming spaces and lowercasing. |
| Null digest, empty ID | `internal/notify/slack.go` | A digest payload of `null` is an error. A blank CVE ID reads `(no ID)`. |
| Comments | `internal/notify/slack.go` | The 20-CVE limit cites PLAN.md §11.3 (Slack Block Kit message chunking: 20 CVEs per message). The CVE ID pattern's comment says why the sequence is bounded at 19 digits: a linked ID is not cut, so the bound limits the link's length. |
| Log entry text | `dev/implementation-log/2026-12-10T1109Z-slack-block-kit-renderers.md` | The JSON encoding line names the `\u003c` escape again; the Write tool had decoded it to `<`. |

## Key implementation decisions

- **Header from the unescaped title.** No live Slack check of entity decoding in plain_text was possible. A plain_text header never renders mentions or links, so it is built from the title as written, and a rule named `R&D <x>` shows as written instead of as `R&amp;D &lt;x&gt;`. The fallback `text` and every mrkdwn string stay escaped. `TestSlackMessages_HeaderIsPlainTitle` covers this.
- **The rule or report name also gets `replaceHiddenRunes`.** It is not feed text, but a right-to-left override in it would reorder the count in the header.
- **An unlinked CVE ID is trimmed after the replacement**, so `CVE-2024-1234\n` shows as `*CVE-2024-1234*`: a trailing space inside `*...*` stops Slack from rendering bold. The link decision still uses the ID as stored, so that ID is not linked.

## Gotchas

- **The description can still look like a marker line.** It keeps its newlines and follows the details line. A description that starts with `:rotating_light: CISA KEV` renders a line that looks like the KEV marker, directly below the real details. This is reported to the coordinator as an open question; options are a `Description:` label, a quote block, or putting the description on one line.
- The Edit tool decodes `\uXXXX` in its input. The test strings for hidden characters use Go's `\U0000XXXX` form, which it leaves alone.
- The formatter hook adds missing imports itself; adding one by hand as well gives a duplicate import.

## Quality checks

- **Tests first:** the new and changed tests failed before the fix (`CVEIDLink` trailing newline, pipe in the base URL, empty ID; `EscapesFeedText` header; `Severity`; `SingleLineFieldsCannotAddLines`; `RemovesControlAndFormatCharacters`; `HeaderIsPlainTitle`; `HeaderTruncation` ASCII and astral; digest long and pipe base URL; null digest). All pass after it.
- **Break test:** with `replaceHiddenRunes` returning each rune unchanged, `TestSlackSeverity`, `TestSlackMessages_SingleLineFieldsCannotAddLines` and `TestSlackMessages_RemovesControlAndFormatCharacters` fail; restored and green.
- `go test ./internal/notify/ -count=1 -run Slack`: pass (22 top-level tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
