# Plan: Slack message format for webhook channels

Date: 2026-12-10. Author: Claude, for Sam. Status: approved for execution by Sam on 2026-12-10, with the codex plan review findings (`dev/plans/reviews/2026-12-10-feature-plans.codex-review.md`) applied.

## 1. Goal

Deliver alerts, resolutions and digests to Slack in Slack's message format. Today a Slack incoming-webhook URL can be used as a generic webhook channel, but Slack receives CVErt Ops' JSON body, which it does not render (PLAN.md §11.1, "Not built: a Slack channel type"). PLAN.md §11.3 and §11.4 already state Slack requirements for "when a Slack type is added": Block Kit messages, at most 20 CVEs per message, chunks sent one after another (never `errgroup`), each chunk's result recorded separately, and the digest count taken from `total_count`, never from the array length (implementation-pitfalls.md NOTIFY-23).

Decision: add a `format` setting to the existing webhook channel instead of a new channel type. A Slack incoming webhook is an HTTPS POST; the webhook channel already has the SSRF-safe client (`internal/notify/client.go` `BuildSafeClient`), redirect refusal, retries, the delivery log and the test endpoint. Only the body differs.

## 2. Design

### 2.1 Channel config

- `WebhookSettings` (`internal/notify/channel_config.go`) gains `Format string` (JSON key `format`), values `json` and `slack`. The strict decoder still refuses unknown keys and case variants.
- On create and PATCH (`internal/api/channels.go` `validateChannelConfig` / `validateWebhookConfig`): when a submitted webhook config has no `format`, the API sets it from the URL: `slack` if the URL's host is exactly `hooks.slack.com`, otherwise `json`. The stored config always holds `format` from then on, so what a channel sends is visible in its config and never decided at delivery time. An explicit `format` is kept as given.
- Delivery treats a stored config with no `format` (rows created before this change) as `json`.
- `format: "slack"` with custom headers is allowed (Slack ignores them).
- The tier gate is unchanged: Slack format is a webhook channel, gated as webhooks are today.
- **API exposure.** The API redacts webhook config on output (the URL is masked as a secret). `format` is not a secret: expose it through the config redaction as a plain enum, so create, GET and PATCH responses all show it while the URL stays masked. Tests: create returns `format`; GET shows it; PATCH changing only `format` round-trips; the URL is masked in all three.

### 2.2 Rendering (`internal/notify/slack.go`, new)

- One renderer per delivery kind: alert (`row.Payload`, a JSON array of `cveSnapshot`), resolution, digest (`digestPayload{TotalCount, CVEs}`). The resolution renderer reads the stored resolution snapshot array (`resolutionSnapshot` entries with their reasons, as the worker stores them in `row.Payload`), not the `{"event_type":"resolution",...}` wrapper the JSON format builds at send time. Confirm the stored shape in `internal/notify` before writing the renderer.
- Message shape: Block Kit JSON, `text` fallback (required by Slack for notifications), a header block with the rule or report name and count, then per CVE a section block with CVE ID (linked to the CVE's page in the CVErt Ops UI when the base URL is configured, otherwise plain), severity, CVSS v3 score, EPSS score, KEV marker, and the description truncated to 300 characters, separated by dividers, and a context block with "n of N" when chunked. Severity is shown with a text label and a coloured emoji (Block Kit has no per-block colour); update PLAN.md §11.4's "color-coded" wording to say so.
- **Escaping (security-relevant):** CVE descriptions and package names are attacker-controlled. Escape `&`, `<` and `>` as Slack's mrkdwn requires (`&amp;`, `&lt;`, `&gt;`) in every text field built from feed data, so that a description cannot inject `<!channel>`, `<!here>`, user mentions or links. Never put feed text inside a link target. Tests feed descriptions containing `<!channel>`, `<https://evil.example|click>` and `@here` and assert the rendered JSON shows them escaped.
- Limits: section text at most 3,000 characters, at most 50 blocks per message; 20 CVEs per message keeps each message well under both. Test the largest case (20 CVEs with maximal descriptions) against both limits.
- Digest: the header uses `total_count`, and when `total_count` exceeds the CVEs in the payload the last message says how many more there are.

### 2.3 Chunked delivery

- `Worker.deliver` (`internal/notify/worker.go`) branches on the channel's format for webhook channels: `json` unchanged; `slack` renders the chunks and sends them one at a time through the existing `Send` (signing headers included; harmless to Slack).
- **Pacing per destination.** Slack accepts about one message per second per webhook URL (PLAN.md §11.2), and several deliveries to one URL can run at once on different workers. Pace with a process-wide limiter keyed by destination (the URL), 1 message per second, shared by every delivery in the process; a per-delivery sleep is not enough. On HTTP 429, honour `Retry-After` through the existing retry path (the delivery fails this attempt with a retry time no earlier than `Retry-After`). Inject the limiter's clock so tests do not sleep. Test: two deliveries to one URL started together send no two chunks within the pacing interval.
- **Per-chunk results:** migration `000068_delivery_chunks_sent` adds `notification_deliveries.chunks_sent integer NOT NULL DEFAULT 0` and `chunks_destination text NULL`, a hash of format and URL identifying where the counted chunks went. After each successful chunk the worker records progress in its own short transaction (never holding a transaction during the HTTP call, PLAN.md §11.2). A retry resumes at chunk `chunks_sent + 1` only if `chunks_destination` matches the channel's current format and URL; if the channel's destination changed, progress resets to 0 and all chunks go to the new destination. A manual replay of a delivery resets `chunks_sent` to 0. The delivery succeeds when all chunks are sent; a failed chunk fails the delivery with the existing retry rules, and the recorded error names the chunk (`chunk 3 of 5: ...`).
- **Fencing.** Each progress write and the terminal status write are fenced on the worker's claim, for example `UPDATE ... SET chunks_sent = $k, updated_at = now() WHERE id = $1 AND status = 'processing' AND chunks_sent = $k - 1` (use the claim columns the worker already uses to detect stale claims; refresh `updated_at` so a long chunked delivery is not reclaimed as stale). If a fenced write affects no row, another worker owns the delivery: stop sending at once and do not write a terminal status.
- **At-least-once per chunk.** If Slack accepts a chunk and the checkpoint write then fails, the retry resends that chunk once. Document this in PLAN.md §11.3 (Slack chunks are delivered at least once; a duplicate chunk is possible after a database failure, never a lost one).
- Chunking is deterministic for a given payload (same order, same split), so a resumed retry sends the same remaining chunks.
- The `json` format ignores `chunks_sent` (always one request).

### 2.4 Test endpoint

`testWebhookChannel` (`internal/api/channels.go`) sends a Slack-formatted test message when the channel's format is `slack`, so a user can see it render.

### 2.5 Not in scope

A separate `slack` channel type, Slack apps/OAuth/bot tokens, Microsoft Teams, frontend channel UI (none exists).

## 3. Tasks

Each task is test-first.

1. **Config.** `format` key parsing, strictness, defaulting from the URL on create and PATCH, legacy rows read as `json`, `format` exposed through the redaction (2.1). Tests in `channel_config_test.go` and `internal/api/channels_test.go` (the tests asserting `type:"slack"` is refused stay as they are).
2. **Migration** for `chunks_sent` (run the `schema-review` skill first). Store test.
3. **Renderers.** Unit tests per kind, escaping tests (2.2), limit tests, digest `total_count` test, deterministic chunking test (45 CVEs → 20/20/5).
4. **Chunked delivery with resume.** Worker tests with an `httptest` server (as `worker_test.go` does, with `plainHTTPClient()`): 45 CVEs → three requests in order; failure on the second request → delivery failed with `chunks_sent = 1` and the error naming chunk 2; retry → only chunks 2 and 3 sent; destination changed between attempts → all three chunks sent to the new URL; manual replay → all three sent; a stale claim (another worker reclaimed the row) → the fenced write fails and the worker stops without a terminal write; checkpoint write failure after an accepted chunk → that chunk is resent once on retry; HTTP 429 with `Retry-After` → retry no earlier than that; per-destination pacing test (2.3). Inject the limiter clock so tests do not sleep.
5. **Test endpoint** for Slack format.
6. **Docs.** PLAN.md §11.1 (webhook `format` key; Slack is a webhook format, not a channel type), §11.3 and §11.4 (as built: emoji severity, `chunks_sent` resume), Appendix A `notification_deliveries` column.
7. **security-review** skill on the renderer (feed text into a chat system) and **pitfall-check** on the worker changes.

## 4. Verification

- Targeted: `go test ./internal/notify/... ./internal/api/... -count=1 -run 'Slack|Channel|Webhook|Deliver'`.
- `golangci-lint run --allow-parallel-runners`.
- Before the PR: `go test ./... -count=1 -timeout=600s` once.

## 5. Execution notes

- Branch from local `dev`; PR to `dev`. New code files start with two `ABOUTME:` lines.
- Migration number: before opening the PR, rebase on `origin/dev`; if `000068` is taken, renumber to the next free number.
- Add an entry to `dev/implementation-log/` per commit, as `dev/implementation-log/README.md` describes.
- No new dependency: build Block Kit JSON with plain structs.
