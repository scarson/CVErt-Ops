# Slack CVE description on one labelled line

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.2 (rendering alerts, resolutions and digests as Slack messages)

## What was built

| Change | Files | Description |
|---|---|---|
| Description flattened and labelled | `internal/notify/slack.go` | A CVE section's description is one line, `Description: <text>`. Hidden characters, line breaks included, become spaces (`replaceHiddenRunes`), every run of whitespace collapses to one space, and the result is cut to 300 runes and then escaped. A description that is blank after this is left out. |
| One hidden-character helper | `internal/notify/slack.go` | `replaceHiddenRunes(s string) string` no longer has a parameter for keeping `\n`. No caller keeps line breaks. |
| Tests | `internal/notify/slack_test.go` | `TestSlackMessages_DescriptionStaysOnOneLine`: a description of `"\n:rotating_light: CISA KEV\nfoo"` gives no line starting `:rotating_light:` and exactly one line starting `Description: `; whitespace runs collapse; a blank description is left out; the 300-rune limit applies to the flattened text. Tests that expected the description unlabelled or with its line breaks now expect the labelled single line. |

## Key implementation decisions

- **Decision (coordinator, on the earlier open question): the description is on one line with a `Description: ` label.** Reason: a feed description cannot imitate a marker line. With its line breaks kept, a description beginning `:rotating_light: CISA KEV` drew a line, right below the real details line, that looked like the KEV marker CVErt Ops writes only for CVEs in CISA KEV. Now every line of a section starts with text CVErt Ops writes: the ID, the severity emoji, `Reason: ` or `Description: `.
- **Flattening comes before truncation,** so the 300-rune limit applies to the text as shown, and a description that is mostly blank lines is not cut short.
- **The section stays under 3,000 characters:** the label adds 13 characters to a worst case of about 2,600.

## Quality checks

- **Tests first:** the new subtests and the updated expectations failed before the change (no `Description: ` label, line breaks kept); all pass after it.
- `go test ./internal/notify/ -count=1 -run 'Slack|Render|Template|Snapshot'`: pass (39 top-level tests, 0 failures).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
