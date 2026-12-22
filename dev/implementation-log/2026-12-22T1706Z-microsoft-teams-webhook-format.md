# Microsoft Teams webhook format

> **Date:** 2026-12-22
> **Commits:** from `ef1c5b42` on, on `claude/teams-channels`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`, PR 3

## What was built

| Feature | Files | Description |
|---|---|---|
| The format | `internal/notify/channel_config.go`, `internal/api/channels.go`, `internal/audit/redact.go` | `format` `teams` on webhook channels; a config for a Power Automate host without a `format` is refused |
| Shared message content | `internal/notify/message_content.go`, `slack.go` | payload parsing, wording, text cleaning and cutting, used by both renderers; Slack's output is unchanged |
| Rendering | `internal/notify/teams.go` | Adaptive Card 1.2 messages of at most 10 CVEs, 25 for a digest; feed text only in `RichTextBlock` runs |
| Delivery | `internal/notify/chunked_delivery.go`, `pacer.go`, `worker.go` | one chunk loop for both formats; Teams paced to one message per 50 seconds per URL, one message per attempt |
| Channel test | `internal/api/channels.go` | a test card, and a `note` that a 2xx is not proof that the message appeared |
| Web app | `web/src/lib/channels.ts` | the format's name; the page that runs the channel test is not built yet, and shows `note` when it is |
| Guide | `docs/microsoft-teams.md` | creating the workflow and the channel, and where to look when a message is missing |

## Key implementation decisions

- **The shared pieces are in a file of their own**, not left in `slack.go` as the plan had it. The alternative was a second payload parser or a Teams renderer that calls functions named for Slack.
- **The Slack `chunks_destination` value is pinned in a test**, so the shared loop cannot restart Slack deliveries that are half sent.
- **One interval for all limits.** A limiter with a window per limit would send short bursts faster (25 in the first 5 minutes), but it holds a history that a restart loses, and it needs new code. One message per 50 seconds needs only a constant.
- **HTML escaping is off in the JSON encoder.** Go writes `<` as six characters otherwise, which the size limits do not count.

## Gotchas discovered

- **Microsoft's page on using connectors also lists limits per channel** (60 requests per 30 seconds, 100 per hour, 150 per 2 hours, 1,800 per day) under "Rate limiting for connectors". It does not say whether they apply to Workflows. The pace keeps to them in any case: a message over a limit would be lost without an error. An alert of 500 CVEs was measured at 44m55s, 50 messages in 50 claims with no attempt counted (simulated clock, real database).
- **Teams on iOS and tablets has rendered Markdown in `TextRun`** ([forum report](https://techcommunity.microsoft.com/discussions/teamsdeveloper/teams-adaptive-card-textrun-is-rendering-markdown/4079224), reproduced by Microsoft in 2024, "seems to be fixed" in 2025). The renderer therefore puts a space into every `](` of untrusted text. Backslash escapes would be shown on the clients that work.
- **`adaptivecards` in jsdom shows no `TextRun` text**, because jsdom has no `innerText`. A polyfill in the test script was needed to check a card outside Teams.

## Quality checks

- **go build ./..., go vet ./...:** clean, after merging `dev`
- **golangci-lint** on `internal/notify`, `internal/api`, `internal/audit`: 0 issues
- **Tests:** narrow runs of the changed tests pass. Of 18 deliberate defects in the renderer, the delivery and the API, 15 were caught at once; tests were added for the other three (hidden characters in a severity, HTML escaping, the CVE count in the progress identity).
- **Independent review:** 4,000 random payloads gave the same Slack output, byte for byte, as `dev`. 23 deliberate defects, among them the pace, link breaking, resume, the claim check and the host rules, were all caught by the tests. With 60 Teams deliveries waiting for one URL, a JSON webhook of the same org was sent after 7 seconds and no attempt was counted.
- **Outside Teams:** a card with hostile text was rendered with `adaptivecards` 3.0.6 and markdown-it, in a scratch directory: no parse or validation event, and the only link was the CVE ID's.
- **Not done:** the check in a real tenant (Task 3.5). No message was sent to a Microsoft endpoint. Teams' own rendering, on desktop and mobile, and the status codes of a real workflow are not verified.
