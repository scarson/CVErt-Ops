# Slack Block Kit renderers

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.2 (rendering alerts, resolutions and digests as Slack messages)

## What was built

| Component | Files | Description |
|---|---|---|
| Renderer | `internal/notify/slack.go` | `slackMessages(kind string, payload []byte, title, baseURL string) ([][]byte, error)` renders a delivery's stored payload (`alert`: `[]cveSnapshot`; `resolution`: `[]resolutionSnapshot`, the stored array, not the send-time `event_type` wrapper; `digest`: `digestPayload`) as Block Kit message bodies in send order, at most `slackCVEsPerMessage` (20) CVEs each. Unknown kind or unparseable payload is an error. |
| Test message | `internal/notify/slack.go` | `SlackTestMessage() []byte`: fallback text and one section, "Test notification from CVErt Ops", for the channel test endpoint. |
| Tests | `internal/notify/slack_test.go` | 19 top-level tests: message shape per kind, CVE ID linking rules, escaping of hostile feed text and rule names, severity labels, rune truncation, Slack size limits at the largest case, 45 CVEs split 20/20/5 and byte-identical on a second render, digest `total_count` remainder line, errors, test message. |

Message layout: a `plain_text` header ("<rule>: N new CVE(s)", "<rule>: N CVE(s) resolved", "<report>: N CVE(s)" with N from `total_count`), then a section per CVE with dividers between them, then a context block with "Message k of n" when there is more than one message. The last digest message adds "and M more CVEs not shown" (with a link to the base URL when set) when `total_count` exceeds the CVEs in the payload. The top-level `text` fallback is the header, plus " (message k of n)" when split.

## Key implementation decisions

- **Every mrkdwn text object is `verbatim: true`.** Without it Slack preprocesses mrkdwn: it turns bare URLs into links and parses some mentions. Escaping alone covers `<...>` sequences; verbatim also stops a description's plain `https://...` from becoming a link and a bare `@here` from being read as a mention.
- **Escaping:** `slackEscape` replaces `&`, then `<`, then `>`. It is applied to every string built from feed data (CVE ID, severity, reason, description), to the rule or report name, to the header and the `text` fallback, and to the base URL inside the links CVErt Ops builds. The header is escaped too: Slack documents `&`, `<` and `>` as control characters in text objects generally, and the 150-character header limit is measured on the escaped text.
- **Feed text limits, in runes before escaping:** description 300, ID 64, unrecognised severity 32, reason 100; a cut string ends with "…". Escaping makes one rune at most five characters, so a section stays under Slack's 3,000-character limit. The header name is cut on the escaped text so the whole header fits 150 runes without splitting an entity.
- **CVE ID links:** only for IDs matching `^CVE-\d{4}-\d{4,19}$` when a base URL is set (trailing `/` trimmed). The sequence is bounded at 19 digits so a linked ID cannot grow the section without limit. If a section with the link would exceed 3,000 runes (only possible with a base URL of hundreds of characters), the ID is sent unlinked.
- **Unrecognised severities** (for example `NONE`) are shown escaped after `:white_circle:`; a missing one reads "Unknown". Only CVSS v3 is shown, as the plan specifies; the email also shows CVSS v4.
- **JSON encoding** uses `json.Encoder` with `SetEscapeHTML(false)`, so the body holds `<`, `>` and `&` as Slack reads them rather than as `\u003c` escapes. Both are valid JSON; this keeps the body readable and makes a raw-bytes check for `<!` meaningful in tests.
- **Digest edge cases:** `total_count` 0 with no CVEs gives one message with a "No CVEs matched." section. `total_count` above 0 with no CVEs (the digest query should not produce this) gives the header and "N CVEs not shown".

## Gotchas

- Byte truncation in `snapshotsToCVESummaries` (email) can split a UTF-8 sequence; the Slack path uses `truncateRunes`, which never does.
- The test helper type for decoded text objects and a constant for the test-message text first had the same name in one package; the constant is `slackTestNotification`.

## Quality checks

- **Tests first:** every new test failed against a stub that returned "not implemented"; all pass after the implementation.
- **Break test:** with the `<` replacement removed from `slackEscape`, 7 of the 19 tests fail (escape table, hostile feed text, severity, truncation, limits, header, reason); restored and green.
- `go test ./internal/notify/ -count=1 -run Slack`: pass (19 top-level tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
