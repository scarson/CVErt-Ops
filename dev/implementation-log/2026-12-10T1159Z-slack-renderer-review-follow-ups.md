# Slack renderer review follow-ups: escaped header length, ID code span, rune cut, detail URL

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.2 (Slack Block Kit renderers)

## What was built

| Change | Files | Description |
|---|---|---|
| Header measured escaped | `internal/notify/slack.go` | `slackHeading` cuts the title with `cutToEscapedSlackLen`, which measures each rune as `slackEscape` would write it (`&` 5, `<` and `>` 4, other runes their UTF-16 length). The header stays within 150 whether Slack counts the plain_text as written or escaped. The header block still holds the unescaped title. `cutToSlackLen` had no other caller and is replaced. |
| ID code span | `internal/notify/slack.go` | `slackCVEID`: an unlinked ID whose trimmed label does not match `slackLinkableCVEID` is shown in a code span, like an unrecognised severity: backticks become `'`, then the label is cut to 64 runes and escaped. A label that matches the pattern stays bold. `(no ID)` stays bold. |
| Rune cut floor | `internal/notify/template.go` | `truncateRunes` keeps `max(0, maxRunes - len(suffix))` runes, so a limit smaller than the suffix returns the suffix alone instead of the input uncut. |
| Detail URL slash | `internal/notify/template.go` | `cveDetailURL` trims trailing `/` from the base URL, so email detail links have no `//cves/` when `EXTERNAL_URL` ends with `/`. |
| Tests | `internal/notify/slack_test.go`, `internal/notify/render_test.go` | Header truncation cases for 300 `&` (27 kept, 150 escaped) and 500 `<` (33 kept), with an escaped-length check here and in `TestSlackMessages_StayWithinSlackLimits`. `TestSlackAlert_CVEIDLink` cases for `x* :rotating_light: CISA KEV *y`, a backtick, a GHSA ID without a base URL and a base URL ending `//`; the non-CVE cases expect a code span. `TestTruncateRunes`, `TestCVEDetailURL`, and a trailing-slash case in `TestSnapshotsToCVESummaries_EdgeCases`. |

## Key implementation decisions

- **No bold around the code span.** The non-CVE ID line is the code span alone (`` `GHSA-abcd-efgh-ijkl` ``). Whether Slack pairs a bold `*` outside a code span with a `*` inside it is not documented, so the span is not wrapped in bold; a CVE ID stays bold.
- **Pattern checked on the cleaned label.** The code-span decision uses the label after hidden characters are replaced and spaces trimmed, so `CVE-2024-1234\n` still renders bold. Linking still needs the raw ID to match.
- **Test fixtures.** Tests that used `CVE-2024-1` and `CVE-2024-2` as plain IDs (a one-digit sequence is not a CVE ID) use `CVE-2024-0001` and `CVE-2024-0002`, so they keep checking the bold ID line.

## Quality checks

- **Tests first:** before the change the header cases kept 135 runes (escaped 555 and 690), the ID cases rendered bold, `truncateRunes("abcdef", 2, "...")` returned `abcdef`, and `cveDetailURL("https://app.example.com/", ...)` gave `//cves/`.
- `go test ./internal/notify/ -count=1 -run 'Slack|Render|Template|Snapshot|Truncate|CVEDetailURL'`: pass (56 top-level tests, 135 tests and subtests).
- `go test ./internal/notify/ -count=1` (whole package, as the rendering change reaches the delivery tests): pass.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
