# Microsoft Teams messages, weekly digests and watchlist-scoped digests: implementation plan

> **For Claude:** execute with `superpowers:subagent-driven-development`: one implementer subagent per PR below, its tasks in order, then a spec review and a code-quality review before the PR is marked ready.

**Goal:** post notifications to Microsoft Teams, send digests weekly, and make digests respect the watchlists a report stores.

**Design:** `dev/plans/2026-12-22-teams-channels-and-digests-design.md`. It is authoritative. Where this plan and the design disagree, the design wins: stop and report it.

**Tech stack:** Go 1.27, PostgreSQL 18, sqlc v1.30.0, golang-migrate, huma, testcontainers. No new dependency.

Date: 2026-12-22. All PRs go to `dev`. Never rebase or force-push; bring in `dev` with `git merge origin/dev`.

## Status

This plan is a living document. The agent that works on a PR updates its row in the same PR.

| PR | Content | Depends on | Migration | Status |
|---|---|---|---|---|
| 1 | Email `To` header | nothing | none | built, in review (`claude/email-to-header`) |
| 2 | Watchlist matching defects | nothing | none | built, in review (`claude/watchlist-matching-defects`) |
| 3 | Teams webhook format | fan-out branch on `dev` | none | built on `claude/teams-channels`, in review; not yet checked in a real tenant |
| 4 | Weekly digests | fan-out branch on `dev` | 000076 | built, in review (#551) |
| 5 | Watchlist-scoped digests | PRs 2 and 4 on `dev` | none | built on `claude/digest-watchlist-scope`, in review; not measured on the kept ingest |

"Fan-out branch" is `claude/alert-fanout-impl-7f13e9` (alert fan-out recorded on the event, migration 000074). To check that it is on `dev`: `git ls-tree --name-only origin/dev migrations/ | grep 000074` prints two files.

## Execution strategy

Subagent-driven, one worktree per PR. PRs 1 and 2 can run in parallel at any time. PRs 3 and 4 can run in parallel once the fan-out branch is on `dev`; they share `internal/notify/slack.go`, two test files and the generated files, so the second one to merge brings in `dev`, regenerates and reruns its tests. PR 5 comes last. PR 5 is the only one with a hard performance requirement and deserves the most review.

## Rules for every PR

These are part of every task below.

**Before starting work**
1. Read `CLAUDE.md`, the design sections the PR names, and invoke `superpowers:test-driven-development`.
2. Read `dev/testing-pitfalls.md` sections 3, 4, 7, 10 and 16, and the implementation-pitfalls entries the PR names (`dev/implementation-pitfalls.md`).
3. Check the code against the "Today" text of each task. File positions are given by function name because line numbers move. If the code differs in a way that changes the task, stop and report it.

**For each task:** write the failing test, run it and see it fail for the stated reason, write the code, see it pass, commit. Tests run against a real database and real HTTP or SMTP servers (`testutil.NewTestDB`, `httptest`, `testutil.SharedSMTP`), not mocks. Do not sleep to force an order.

**Before marking a task complete**
1. Review its tests against `dev/testing-pitfalls.md`.
2. Check error paths and edge cases.
3. Run the tests and confirm they are green.

**Before the PR is ready**
1. Review the whole PR at least three times: against the design, for failure and concurrency paths, and for scope. Go on until a round finds nothing.
2. Run each changed package once in full, `go vet ./...`, `go build ./...` and `golangci-lint run` on changed packages. The full suite runs before the merge to `dev`.
3. Run the `pitfall-check` skill, `plan-check` for the PLAN.md sections named, and `security-review` for PRs 1, 2, 3 and 5.
4. Update PLAN.md as the PR says, add one entry file in `dev/implementation-log/`, and update the status table above.

**Generated files**, after a change of a request or response type or its docs, from the worktree root:
```bash
GENERATE_OPENAPI=1 go test -count=1 -run '^TestOpenAPISpec$' ./internal/api/
web/node_modules/.bin/openapi-typescript openapi.json -o web/src/lib/api/schema.d.ts
go generate ./internal/apiclient/gen/
```
Then run `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestResponseEncoding` (`internal/api`) and `TestClientInStep` (`internal/apiclient/gen`). `internal/api` tests need `web/dist` and the types need `web/node_modules`: see "Worktree base branch" in CLAUDE.md, and run `npm ci` in `web`. The generated Go client has no channel or report operation, so it should not change. After a change in `internal/store/queries`: `go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.30.0 generate`, with no unrelated churn.

**The SPA pages are built at the same time** (`dev/plans/2026-12-22-spa-admin-pages-plan.md`, section "Other work in flight"). Whichever side merges second makes the edit that joins them. If the page is not on `dev` when a PR here is ready, only `schema.d.ts` changes. If it is, the PR also makes the edit its document task names, with component tests, and nothing else in `web/src`.

**Out of scope for every PR:** other SPA changes, AI summaries, renaming or reorganising code a task does not name, and compatibility code for data written before the PR.

---

## PR 1: a `To` header on every email

Design section 3. Branch `claude/email-to-header`. Files: `internal/notify/email.go`, `internal/notify/email_test.go`, PLAN.md §11.4.

**Precondition check (no code expected).** `ListChannelsForReport` and `ListActiveChannelsForDigest` must join `notification_channels` on `nc.id = rc.channel_id AND nc.org_id = rc.org_id`. The fan-out branch does this in `internal/store/queries`, with tests in `internal/store/report_channel_test.go`. If that branch is on `dev`, confirm it and say so in the PR body. If it is not and will not merge soon, do not copy the change: report it, since two branches editing the same queries would conflict.

### Task 1.1: address the message

**Today:** `EmailSend` calls `m.Bcc(recipients...)` and sets no `To`, for one recipient as for fifty. It has callers in `internal/notify/worker.go` and `internal/api` (channel test, invitations, password reset, MFA codes, email verification); none of them changes.

**Change:** in `EmailSend`, replace the `Bcc` call:
- `len(recipients) == 1`: `m.To(recipients[0])`, error text `email send: set to: %w`.
- more: `m.Bcc(recipients...)` as now, then `m.SetGenHeader(mail.Header("To"), "undisclosed-recipients:;")`. go-mail v0.7.3 has no address-header form for an empty group, so the generic header is used.

Update the file's `ABOUTME` lines and the function comment to describe this. Do not send one message per recipient, and do not touch the TLS or authentication options.

**Tests** in `email_test.go`, with `testutil.SharedSMTP` and `NewMailbox`:
- `TestEmailSend_SingleRecipientInTo`: one recipient. The received message's `To` header is that address and there is no `Bcc` header.
- `TestEmailSend_SeveralRecipientsHidden`: three mailboxes. Each gets the message; in each, `To` is exactly `undisclosed-recipients:;`, there is no `Bcc` or `Cc` header, and no header or body contains any of the three addresses. The sink may add delivery headers of its own that name the mailbox it delivered to: exclude those by exact header name, listed in the test with the reason, not by pattern.
- `TestEmailSend_SingleRecipientWithName`: `Ana <ana@…>` is delivered and `To` holds the address.

**Red:** the first fails because `To` is missing, the second because `To` is missing.

**PLAN.md:** in §11.4's Email row, add that a single recipient is in `To` and several are in Bcc under `To: undisclosed-recipients:;`.

**Accept when:** the three tests and the existing tests of `internal/notify` and `internal/api` that read received mail pass.

---

## PR 2: watchlist matching defects

Design section 4. Branch `claude/watchlist-matching-defects`. Pitfalls: DB-27, NOTIFY-26 for lock order. The two tasks are independent of each other.

### Task 2.1: deleting a watchlist deletes its items

Files: `internal/store/queries/watchlist.sql`, generated code, `internal/store/watchlist.go`, `internal/store/watchlist_test.go`, `internal/alert/watchlist_cve_test.go`.

**Today:** `DeleteWatchlist` runs only `SoftDeleteWatchlist`. The items keep `deleted_at IS NULL`, and `watchlistExpr` (`internal/alert/dsl/compiler.go`) checks only the items, so a bound rule keeps matching them.

**Change:** add the query
```sql
-- name: SoftDeleteWatchlistItemsOfList :exec
-- Soft-deletes the live items of a watchlist that is being deleted, so that rules and
-- reports still bound to it match nothing.
UPDATE watchlist_items
SET deleted_at = now()
WHERE watchlist_id = $1 AND org_id = $2 AND deleted_at IS NULL;
```
and call it in `DeleteWatchlist`, in the same transaction, after `SoftDeleteWatchlist`. The order matters: the update of the list row waits for an item writer that holds `LockWatchlist`, and the item update, a later statement under READ COMMITTED, then sees what that writer committed. Item writers that come later find no live list. The comment of `DeleteWatchlist` says that the items are deleted too, and the file's `ABOUTME` line no longer says that soft-delete preserves items: retention removes them later. Do not add a join on `watchlists` to any matcher, and no backfill migration.

**Tests:**
- `TestDeleteWatchlist_DeletesItems` (store, through `AppStore`): two lists in one org and one in another; delete the first. Its items all have `deleted_at` set; the items of the other two lists are live.
- `TestDeleteWatchlist_WaitsForItemWriter` (store): model it on `TestCreateWatchlistItem_WaitsForWatchlistLock`. An open transaction holds `LockWatchlist` and has inserted an item; `DeleteWatchlist` waits (`WaitForLockWait`); after the commit it finishes and that item is deleted too.
- `TestWatchlistCVE_DeletedListStopsMatching` (`internal/alert/watchlist_cve_test.go`): model it on `TestWatchlistCVE_RemovedCVEStopsMatching`, with the same fixture (`newCVEListFixture`), and call `DeleteWatchlist` where that test pushes a smaller list. After the next batch run the event is no longer in matched state, and a material change of the CVE gives no new event and no fan-out.

**Red:** the first and third fail because the items are live.

**Consequence to state in the PR body:** the batch path re-checks CVE items deleted since its cursor (`getWatchlistCVEChangesSince`), so deleting a list resolves the open events its CVE items caused, and each rule's channels get the resolution notices. That is what emptying the list first does today. No code is needed for it.

### Task 2.2: a CPE item is a literal prefix

Files: `internal/alert/dsl/compiler.go`, `internal/alert/watchlist_cpe_test.go`, `internal/alert/dsl/testdata/where.golden`.

**Today:** `WatchlistCPEMatchSQL(cpe, item)` returns `cpe.cpe_normalized LIKE (item.cpe_normalized || '%')`. It is used by `watchlistExpr` and by the alert event listing in `internal/store/alert_rule.go`; both must keep using it.

**Change:** return `starts_with(<cpe>.cpe_normalized, <item>.cpe_normalized)`. Do not escape the item instead.

**Item case (added in review).** Feeds' CPEs are stored in lower case, and an item with an upper-case letter was accepted and never matched. The API and the client store an item's CPE in lower case, and `WatchlistCPEPrefixSQL(item)` folds one stored otherwise. `WatchlistCPEMatchSQL(cpe, prefix)` takes that prefix expression.

**Tests:** `TestWatchlistCPEMatch_LiteralPrefix` (`internal/alert`), table-driven, in the manner of `TestEvaluatorRealtime_CPEWatchlistMatchesRunningOnPlatforms` in the same file, but with a hand-built `CanonicalPatch` that carries the one CPE, ingested with `merge.Ingest`. Before evaluating, read the CVE's `cve_affected_cpes` row and check that it holds the CPE as written, so that a normalisation step cannot make a row pass for the wrong reason:

| Item | CPE of the CVE | Event |
|---|---|---|
| `cpe:2.3:a:gnu:g\+\+:` | `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*` | yes |
| `cpe:2.3:a:acme:foo_bar:` | `cpe:2.3:a:acme:foo-bar:1.0:*:*:*:*:*:*:*` | no |
| `cpe:2.3:a:acme:foo_bar:` | `cpe:2.3:a:acme:foo_bar:1.0:*:*:*:*:*:*:*` | yes |
| `cpe:2.3:a:acme:100%25:` | `cpe:2.3:a:acme:100x25:1.0:*:*:*:*:*:*:*` | no |

In the first row, also check that the alert event listing (`Store.ListAlertEvents` with `ExpandRule`, column `matches`) names the item, since it uses the same function. Backslashes are part of the values: use raw strings.

**Red:** rows 1, 2 and 4 fail.

`TestWhere_UnchangedShapesMatchGolden` pins the SQL text and fails after the change. That is the deliberate change its header describes: rewrite the file with `go test ./internal/alert/dsl/ -run '^TestWhere_UnchangedShapesMatchGolden$' -update-where-golden`, and check that only the lines holding the CPE condition differ.

**PLAN.md:** §9.2, CPE rule: a literal prefix, case as normalised. §9.1 or §9.3, whichever describes deletion: deleting a watchlist deletes its items, so rules and reports bound to it match nothing. Add a pitfall entry (next free number in the `DB-` series) "User text used as a LIKE pattern", with the `g\+\+` example.

**Accept when:** all tests above pass and no `LIKE` on a watchlist item is left: `grep -rn "LIKE (" internal --include=*.go` shows none.

---

## PR 3: the Teams webhook format

Design section 5. Branch `claude/teams-webhook-format`. Read first: `internal/notify/slack.go`, `slack_delivery.go`, `pacer.go`, `channel_config.go`, `dev/plans/2026-12-10-slack-webhook-format-plan.md`. Pitfalls: NOTIFY-23 (count from `total_count`), NOTIFY entries on chunk progress and claims.

### Task 3.1: the format in config, validation and audit

Files: `internal/notify/channel_config.go`, `internal/api/channels.go`, `internal/audit/redact.go`, their tests.

**Change:**
- Constant `WebhookFormatTeams = "teams"`, documented as "sends Adaptive Cards to a Microsoft Teams workflow". Accept it in `CheckWebhookSettings`. `ErrWebhookFormat` reads `webhook format must be 'json', 'slack' or 'teams'`; update the two tests that pin its text and the comments that list the formats.
- `RedactChannelConfig` shows `teams` unmasked, like the other two.
- In `validateWebhookConfig`, after the empty-format check: when `format` is not sent and the URL's host is a Power Automate host, return an `ErrorDetail` at `body.config.format` with the message `format is required for a Power Automate URL: use 'teams' for a Teams workflow, or 'json' for a flow that reads the CVErt Ops JSON body`. Add `isPowerAutomateHost(host string) bool`: lower-case, without a trailing dot, ends in `.logic.azure.com` or `.api.powerplatform.com`. Use `u.Hostname()`, so a port does not matter. Because the check is in the validation, create and PATCH both apply it, and `withChannelFormat` does not change.
- The `config` doc strings of the create, PATCH and response types name `teams`, say that `format` is required for Power Automate hosts, that a Teams workflow must accept "Anyone" (no Microsoft sign-in) and that a custom `Authorization` header makes such a workflow fail.

Do not infer `teams` from any URL, refuse hosts of retired connectors, or restrict `teams` to Microsoft hosts.

**Tests:** extend `TestValidateWebhookConfig_FormatKey`, `TestCreateChannel_WebhookFormat` and `TestChannelWebhookFormat_ReadAndPatch`:
- `teams` is accepted, stored and shown unmasked in the response and in the audit record; `Teams` is refused.
- No format: `https://prod-01.westus.logic.azure.com:443/workflows/x`, `https://abc.01.environment.api.powerplatform.com/powerautomate/x` and the same with upper-case host and trailing dot are refused at `body.config.format`. `https://evil-logic.azure.com/x` and `https://logic.azure.com.example.com/x` get `json`.
- The same URLs with `format` `json` are accepted.
- PATCH with a config for a Power Automate host and no format is refused, and the stored config does not change.

The hosts need not exist: `validateWebhookURL` checks the URL's form and does not resolve names.

### Task 3.2: the renderer

Files: create `internal/notify/teams.go` and `internal/notify/teams_test.go`; edit `internal/notify/slack.go` only to share the pieces named here.

**Change:** `teamsMessages(kind string, payload []byte, title, baseURL string) ([][]byte, error)`, with the contract of `slackMessages`: the JSON bodies in send order, the same split for the same payload, an error for an unknown kind, an unparsable payload or a null digest.

Body of one message (`<…>` is text; elements with nothing to say are left out):
```json
{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,"content":{
 "$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.2",
 "msteams":{"width":"Full"},
 "body":[
  {"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"<title>: 3 new CVE(s)","weight":"Bolder","size":"Large"}]},
  {"type":"Container","separator":true,"items":[
   {"type":"TextBlock","text":"[CVE-2026-1234](<base>/cves/CVE-2026-1234)","weight":"Bolder","wrap":true},
   {"type":"RichTextBlock","inlines":[
     {"type":"TextRun","text":"Critical","weight":"Bolder","color":"Attention"},
     {"type":"TextRun","text":" | CVSS v3: 9.8 | EPSS: 42.10% | EXPLOIT AVAILABLE | CISA KEV"}]},
   {"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Reason: <reason>"}]},
   {"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Description: <description>"}]}]},
  {"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Message 1 of 2","isSubtle":true}]}
 ]}}]}
```
Build it from Go structs and encode with HTML escaping off, as `marshalSlackMessage` does.

Rules:
- Heading suffixes, the score formats, the order of the markers and the "(no ID)" and "CVErt Ops" fallbacks are Slack's.
- Severity: `Critical` and `High` have `color` `Attention`, `Medium` `Warning`, `Low` `Good`, a missing one `Unknown` and an unrecognised one its cut text, both without `color`. The comparison ignores case.
- The ID is the linked `TextBlock` only when `slackLinkableCVEID` matches, `baseURL` is not empty, and after percent-encoding `(`, `)` and space in it, it is at most `teamsBaseURLMaxLen = 200` bytes long. Otherwise the ID is a bold `TextRun`. Rename `slackLinkableCVEID` to `linkableCVEID`, since two formats use it.
- Order in `body`: the heading; one `Container` per CVE, or for an empty digest one `RichTextBlock` with the empty text; then, each in a `RichTextBlock` of its own, "Message k of n" when n is over 1, and on the last message the line for CVEs not shown.
- Every other text goes through `replaceHiddenRunes`; descriptions also collapse white space to single spaces, as Slack's do.
- No feed text, title or reason in a `TextBlock`, and no `entities` key anywhere.
- `teamsCVEsPerMessage = 10`; `teamsDigestCVECap = 25`: a digest renders the first 25 of `cves`. The wording of the line for CVEs not shown is `slackDigestRemainder`'s, without its link; its count is `total_count` minus the CVEs rendered. The digest heading's count is `total_count`.
- An empty digest shows the text Slack shows. Give that text one shared name used by both renderers (`digestEmptyText`, a constant). If PR 4 is merged, the constant exists; otherwise create it with the text on `dev`. PR 5 makes it a function of the scope.
- Lengths are in UTF-16 code units of the JSON-encoded text, where `"` and `\` count 2: title 150 less the suffix, ID 64, severity 32, reason 100, description 200, each including a final `…` when cut. `cutToEscapedSlackLen` already does this for Slack's escaping: give it the per-rune length function as a parameter and use it for both, instead of writing a second one.

**Tests:**
- One golden comparison per kind (alert, resolution, digest), comparing decoded JSON with the full expected structure.
- `TestTeamsMessages_UntrustedText`: description, reason, severity, ID and title set to `[x](https://evil.example) <at>everyone</at> **b** ${body()} @{triggerBody()}` and with a line break, U+202E and U+200B added. Walk the decoded card: the only `TextBlock` texts are links to `baseURL`, no `entities` key exists, and each `TextRun` holds the text with the hidden characters replaced by spaces.
- `TestTeamsMessages_ID`: table of a linkable ID, `GHSA-…`, an ID with 20 digits, an empty ID, no base URL, a base URL with `)` and one of 201 bytes.
- `TestTeamsMessages_Size`: 10 resolutions, a digest and an alert with every field at its limit, once each with `😀`, `漢`, `a`, `"` and `\`, a 200-byte base URL and four-digit counts. Each body is at most 25,000 bytes in UTF-8 and in UTF-16 (`2*len(utf16.Encode([]rune(body)))`).
- Splitting: 0, 1, 10, 11 and 45 alerts; a digest with 500 listed and `total_count` 700 gives 3 messages and "and 675 more CVEs not shown".
- Payload errors: malformed JSON, a null digest, an unknown kind.

### Task 3.3: one chunk loop for both formats

Files: `internal/notify/slack_delivery.go` (rename to `chunked_delivery.go` with `git mv`), `pacer.go`, `worker.go`, `export_test.go`, and the tests that call what changes.

**Today:** `deliverSlack` renders with `slackMessages`, paces with `w.pacer`, stops at `slackAttemptBudget` and hashes `slackCVEsPerMessage` in `chunkDestination`.

**Change:**
```go
// chunkedFormat is how a webhook format that sends several messages per delivery renders
// and paces them.
type chunkedFormat struct {
	cvesPerMessage int
	attemptBudget  time.Duration
	pacer          *destinationPacer
	render         func(kind string, payload []byte, title, baseURL string) ([][]byte, error)
}

// chunkedFormat returns the chunked form of a webhook format, and false for a format
// that sends the stored payload as one body.
func (w *Worker) chunkedFormat(format string) (chunkedFormat, bool)
```
- `deliverSlack` becomes `deliverChunks(ctx, row, cfg, f chunkedFormat)`. The loop, the claim renewal, the progress writes and the errors do not change. The render error reads `render <format> messages`.
- `chunkDestination(cfg, cvesPerMessage)`. For Slack the hash must stay what it is.
- `teamsPacer = newDestinationPacer(50*time.Second, systemClock{})` beside `slackPacer`, shared by every Worker, and `teamsAttemptBudget = 5 * time.Second`. Comments give the reasons: 25 posts per 300 seconds per workflow connection, and the hourly and daily limits of the connectors page; the budget is shorter than the interval, so an attempt sends one message and returns its org slot instead of sleeping in it. The budget must not be zero: the pacer reads its clock after the deadline is computed, so a zero budget could refuse every slot.
- `Worker` keeps the field `pacer` for Slack (tests replace it) and gains `teamsPacer`.
- `minStuckThreshold` keeps its value. Generalise its comment: the longest budget of any format.

**Tests:**
- All existing Slack delivery tests pass with only the renamed calls changed.
- `TestChunkDestination`: the pinned Slack hash is unchanged; the Teams hash differs from Slack's for the same URL.
- `TestChunkedFormats_BudgetWithinStuckThreshold`: every format's budget is at most `slackAttemptBudget`.
- In a new `teams_worker_test.go`, with the helpers of `slack_worker_test.go` (`newSlackReceiver`, `queueAlertCVEs`, `makeDue`, `readSlackDelivery`) and a `UseTeamsPacer` hook in `export_test.go` like `UseSlackPacer`. If a helper's name says Slack but it works for both, rename it.
- `TestWorker_TeamsSendsOneMessagePerAttempt`: model it on `TestWorker_SlackAttemptBudgetReleasesDelivery`. The receiver answers 202; the alert has 25 CVEs. After the first attempt one request was made, the delivery is `pending` with `attempt_count` 0 and one chunk recorded, and it is due 50 seconds later, checked as that test checks its delay. After two more attempts, each with the pacer's clock moved on 12 seconds and the row made due with `makeDue`, it is `succeeded` with three requests in order and no CVE repeated.
- `TestWorker_TeamsRetriesNon2xx`: 429 with `Retry-After: 30` on the second message. The attempt counts, the wait is at least 30 seconds, and the retry resumes at message 2.
- `TestWorker_TeamsPacesPerDestination`: two deliveries of one message each to one URL. One is sent, in either order. The other makes no request and is returned to `pending` with `attempt_count` 0, due 50 seconds later, because that slot is past its budget; it is sent once the pacer's clock has moved on 12 seconds and `makeDue` has run. A Slack delivery is not held up by them.

### Task 3.4: the channel test endpoint

Files: `internal/api/channels.go`, `internal/notify/teams.go`, tests, generated files.

**Change:** `TeamsTestMessage()` in the form of `SlackTestMessage()`. `testChannelResult` gains `Note string` with tag `json:"note,omitempty"` and a `doc`. `testWebhookChannel` returns `(note string, err error)`; for a Teams channel whose send succeeded, the note is `Microsoft accepted the test message. Check that it appeared in Teams: a workflow that fails after accepting a request is not reported to CVErt Ops.` For the other formats it is empty.

**Tests:** a Teams channel whose server answers 202 gets 200 with `success: true` and the note, and the server received an Adaptive Card body signed like any webhook. One whose server answers 400 gets 502 with an error and no note. A Slack channel has no `note` key.

### Task 3.5: documents

- PLAN.md: §11.1 (Teams is a webhook format), §11.2 (pacing, attempt budget, and what a 2xx means), §11.3 (chunking table and signing), §11.4 (rendering row), §18 Open work (remove Teams).
- `docs/microsoft-teams.md`, a new page beside `docs/client.md`, linked from README.md's notification section: how to create the workflow (the "Send webhook alerts to a channel" template, "Anyone"), create the channel and test it; that the workflow belongs to a user and stops when that account goes; that the run history is where a missing message is found; that a flow without a trigger for 90 days can be turned off and a digest heartbeat avoids it; that workflows using the same Teams connection share Microsoft's limit of 25 posts per 300 seconds; that government clouds are not supported by the Flow bot. Cite the Microsoft pages from the design.
- SPA, if `web/src/lib/channels.ts` is on `dev`: one `CHANNEL_FORMATS` entry, value `teams`, labels "Microsoft Teams". If `ChannelDetailView.vue` is on `dev` too, its test result shows `note` when the answer has one, since that is where a user learns that a 2xx is not proof.
- **Manual check in a real tenant**, by someone who has one, recorded in the implementation log: one alert, one resolution and one digest of over 10 CVEs; the hostile text of Task 3.2, checked on desktop and mobile; the status code of the answer; a deleted workflow's answer. The PR can merge without it, but says so under "Not verified", and PLAN.md §18 then keeps "Teams messages not yet checked in a real tenant".

**Accept when:** the tests pass, the API types are regenerated, and `grep -rn "json or slack\|'json' or 'slack'" internal` finds nothing.

---

## PR 4: weekly digests

Design section 6. Branch `claude/weekly-digests`. Pitfalls: NOTIFY-21 (re-scan window), API-2 (PATCH pointers), API-17 (response tags).

### Task 4.1: the schedule function

Files: create `internal/notify/digest_schedule.go` and `digest_schedule_test.go`; edit `digest.go`, `digest_test.go`, `internal/api/reports.go`.

**Change:**
```go
// DigestSchedule is when a report runs: a time of day in a time zone, every day or on
// one weekday.
type DigestSchedule struct {
	Frequency string // DigestDaily or DigestWeekly
	Weekday   string // lower-case English name, set only when weekly
	TimeOfDay string // "HH:MM" or "HH:MM:SS"
	Timezone  string // IANA name
}

// NextAfter returns the schedule's first run strictly after t, in UTC.
func (s DigestSchedule) NextAfter(t time.Time) (time.Time, error)
```
Algorithm: take t's calendar date in the time zone; for each day offset from -1 to 8, build the calendar date, skip it when weekly and its weekday differs, compute `time.Date(year, month, day, h, m, s, 0, loc)`, and return the first that is after t. The weekday is that of the calendar date (compute it from a UTC noon on that date), never of the resulting instant, which a clock change can move to the day before. Offset -1 covers a time that a clock change moves past midnight. Offset 8 is needed after a run that a clock change moved to the evening before its weekday (the second Havana row below). An unknown frequency or weekday, a time zone that does not load and an unparsable time are errors. The error for the time is `parseTimeOfDay`'s, unwrapped, because the API shows it.

`ComputeNextRunAt` and `advanceNextRunAt` are removed and their callers use `NextAfter`:
- create and PATCH: `NextAfter(time.Now())`;
- `advanceReport`: `NextAfter(later of time.Now() and report.NextRunAt)`, one call, no loop. The later of the two, because reports are claimed by the database's clock: a worker clock slightly behind would otherwise compute the slot it has just run.

In this task all schedules are daily (`Frequency: DigestDaily`).

**Tests** (no database). Replace the tests of the removed functions with `TestDigestSchedule_NextAfter`, a table in UTC. The replacement covers each case the removed tests covered (regular day, DST forward and back, skipping missed days, invalid time zone, invalid time); say so in the PR body, since tests are otherwise never removed.

| Schedule | After | Next |
|---|---|---|
| daily 02:30 New York | 2026-03-07T07:30:00Z | 2026-03-08T06:30:00Z |
| daily 02:30 New York | 2026-03-08T06:30:00Z | 2026-03-09T06:30:00Z |
| daily 01:30 New York | 2026-10-31T05:30:00Z | 2026-11-01T05:30:00Z |
| daily 01:30 New York | 2026-11-01T05:30:00Z | 2026-11-02T06:30:00Z |
| weekly Monday 09:00 New York | 2026-03-02T14:00:00Z | 2026-03-09T13:00:00Z |
| weekly Sunday 00:30 Havana | 2026-03-02T12:00:00Z | 2026-03-08T04:30:00Z |
| weekly Sunday 00:30 Havana | 2026-03-08T04:30:00Z | 2026-03-15T04:30:00Z |
| weekly Monday 09:00 Tokyo | 2026-12-20T23:59:59Z | 2026-12-21T00:00:00Z |
| weekly Monday 09:00 UTC, weeks late | 2026-12-22T12:00:00Z | 2026-12-28T09:00:00Z |
| daily 09:00 UTC, exactly on the slot | 2026-12-22T09:00:00Z | 2026-12-23T09:00:00Z |

Also a property test over one year for New York, Havana, Lord Howe and Kolkata: chaining `NextAfter` daily gives strictly increasing runs, one per calendar day, and weekly gives 52 or 53. Count runs against calendar dates by position in the chain, not by the local date of the instant (Havana's 8 March run falls on 7 March).

`advanceReport` gets its next run from a function `nextRunAfter(report store.ScheduledReportRow, now time.Time) (time.Time, error)`, so that `TestNextRunAfter` can test the choice of instant without a database: `now` two seconds before `NextRunAt` gives the slot after `NextRunAt`; `now` three days after gives the first slot after `now`.

**Red:** before writing the function, add the second table row to `TestAdvanceNextRunAt` and run it: today's code gives 05:30 instead of 06:30. Then write the new table, which fails to compile until `NextAfter` exists.

### Task 4.2: the columns

Run the `schema-review` skill, then `migration`. Files: `migrations/000076_scheduled_report_frequency.{up,down}.sql` (take the next free number at merge time), `internal/store/queries/scheduled_reports.sql`, generated code, `internal/store/scheduled_report.go`, tests.

```sql
-- frequency is how often a report runs. A weekly report runs on weekday, in the report's
-- time zone. A daily report has no weekday.
ALTER TABLE scheduled_reports
    ADD COLUMN frequency TEXT NOT NULL DEFAULT 'daily'
        CONSTRAINT scheduled_reports_frequency_check CHECK (frequency IN ('daily', 'weekly')),
    ADD COLUMN weekday TEXT NULL
        CONSTRAINT scheduled_reports_weekday_check CHECK (weekday IN
            ('monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday')),
    ADD CONSTRAINT scheduled_reports_weekly_weekday_check
        CHECK ((frequency = 'weekly') = (weekday IS NOT NULL));
```
Down: drop the table constraint and both columns. A down migration turns weekly reports into daily ones; say so in its comment. No semicolon in any migration comment. The table's grants and policies cover the columns.

Queries: `CreateScheduledReport` and `UpdateScheduledReport` set both columns. In `UpdateScheduledReport`, `next_run_at = COALESCE(sqlc.narg('next_run_at')::timestamptz, next_run_at)`; sqlc does not mix positional and named parameters, so name them all. `UpdateScheduledReportParams.NextRunAt` becomes a `sql.NullTime`, null meaning "leave it as it is".

**Tests** (store):
- A round trip of a weekly report; the constraint refuses weekly without weekday, daily with weekday, `Monday` and `monthly` (check the constraint names).
- `TestUpdateScheduledReport_KeepsAdvancedNextRun`: read a due report, advance it with `RunDueDigest`, then update its name with a null `NextRunAt`. `next_run_at` is the advanced one. **Red:** before the change `NextRunAt` cannot be null, so pass the value read before the run, as the handler does; the old value comes back.
- Migration up, down and up again on a database with a weekly and a daily report.

### Task 4.3: the API

Files: `internal/api/reports.go`, `internal/api/openapi_spec.go` if the operations need text, `reports_test.go`, generated files.

- Create and PATCH: `Frequency *string` (`json:"frequency,omitempty"`, `enum:"daily,weekly"`) and `Weekday *string` (`json:"weekday,omitempty"`, `enum:"monday,…,sunday"`), like `scope` in `createAPIKeyBody`. Create without `frequency` is daily. Keep `omitempty` on create, although the fields beside it have none: without it the schema makes the field required and nullable, clients have to send it, and `TestOpenAPISpec_NullableEnumsListNull` fails. Response: `frequency` always; `weekday` as `omitzero` with `nullable:"false"`; both with the same `enum`.
- One function validates the pair for both handlers: `reportScheduleProblem(frequency string, weekday *string) *huma.ErrorDetail`. It also checks that both values are in their lists: the `enum` tags only document, because `decodeJSON` does not validate them.

| Request on | Body | Result |
|---|---|---|
| create | no frequency, no weekday | daily |
| create | weekly, monday | weekly |
| create or PATCH | weekly result without a weekday | 422 `body.weekday`, "weekday is required for a weekly report" |
| create or PATCH | daily result with a sent weekday | 422 `body.weekday`, "weekday applies only to a weekly report" |
| create or PATCH | an unknown frequency or weekday, or an empty string | 422 at that field |
| PATCH weekly | `{"frequency":"daily"}` | daily, weekday cleared, `next_run_at` recalculated |
| PATCH weekly | `{"weekday":"friday"}` | `next_run_at` on the next Friday slot |
| PATCH weekly | `{"frequency":"weekly"}` | keeps its weekday |
| PATCH daily | `{"frequency":"weekly","weekday":"friday"}` | weekly |

- PATCH recalculates when `scheduled_time`, `timezone`, `frequency` or `weekday` is sent or the report is unpaused; otherwise it passes a null `NextRunAt`.
- PATCH to a taken name answers 409 with create's message (`isUniqueViolation`), and a white-space-only name is refused, as on create. `dev` answers 500 and accepts the name. The foundation PR of the SPA pages plan (its task F1) fixes the 409 too: skip whatever is already on `dev`.
- Audit states of create and update gain `frequency`, `weekday` and `timezone`.

**Tests:** every row of the table through HTTP, including the database state after a refused PATCH; the 409; the name rule; the audit record.

### Task 4.4: wording and payload

Files: `internal/notify/digest.go`, `template.go`, `render_test.go`, `templates/email_digest.{html,txt}.tmpl`, `slack.go` (and `teams.go` if PR 3 is merged).

- `digestPayload` gains `Frequency string` with tag `json:"frequency"`, set from the report.
- `DigestTemplateData` gains `Title`, "Weekly Digest" for `weekly` and "Daily Digest" otherwise. It replaces the fixed "Daily Digest" in the subject and headings of both templates.
- The empty text in email, Slack and Teams becomes "No new or changed CVEs matched this report since its last run." It names no period, because a run after an outage covers more than one. The email's second line, "Your watchlists are being monitored.", which is untrue for a report without watchlists, becomes "CVErt Ops is running and will report changes when they appear."
- While in `executeDigestReport`, build the snapshots with `store.NewCVESnapshot` instead of by hand.

**Tests:** subject and heading for both frequencies in HTML and text; the empty text in every renderer (`TestRenderDigest_Heartbeat` and the Slack test that pins the present texts change with them); the payload's exact JSON; `TestWorker_Digest_Weekly` (`worker_test.go`, in the manner of `TestWorker_DigestPipeline_EndToEnd`): a due weekly report with `send_on_empty` sends one delivery and `next_run_at` is seven days on; run again at once, nothing is sent.

### Task 4.5: documents

PLAN.md §12 (as built and not built), §12.1 (columns; next-run rule, replacing the `prev.Day()+1` snippet, which has the drift the design describes; catch-up; heartbeat; payload), §18 Open work (remove weekly digests), Appendix A.4. README.md's digest paragraph if it says daily. SPA, if `ReportFormDialog.vue` is on `dev`: frequency and weekday in the form, and `scheduleText` for a weekly report ("Weekly on Monday at 08:00, Europe/Berlin"). Add a `NOTIFY-` pitfall: "Next run computed from the previous instant", with the 02:30 example.

**Accept when:** the tests pass, the types are regenerated, and `grep -rn "ComputeNextRunAt\|advanceNextRunAt" internal PLAN.md` finds nothing.

---

## PR 5: digests respect their watchlists

Design section 7. Branch `claude/digest-watchlist-scope`. Pitfalls: DB-27 (predicates over child tables), DB-17 (transaction helpers), NOTIFY-21, NOTIFY-23.

### Task 5.1: the set form of the watchlist match

Files: create `internal/alert/dsl/watchlist_set.go`, `internal/alert/watchlist_set_test.go`.

**Change:**
```go
// WatchlistCVESetSQL returns a subquery that lists the IDs of the CVEs in the relation
// source (a table or CTE name with a cve_id column) that match at least one live item of
// the watchlists, and its arguments. It selects the same CVEs as the condition Compile
// builds for a rule's watchlists; it is written for a source of thousands of CVEs, which
// that condition would check one by one. IDs can repeat, and an ID from a CVE item need
// not be in source: use the result only as the right side of IN over source.
func WatchlistCVESetSQL(source string, watchlistIDs []uuid.UUID, orgID uuid.UUID) (string, []any)
```
The SQL is the design's section 7.3, with `?` placeholders as the rest of the package has:
- CVE items: `SELECT wi.cve_id FROM watchlist_items wi WHERE <live> AND wi.item_type = 'cve'`.
- Package items: join key `ecosystem.FoldedValueSQL("PyPI", "cap.package_name") = ecosystem.FoldedValueSQL("PyPI", "wi.package_name")`, and `WatchlistPackageMatchSQL("cap", "wi")`.
- CPE items: cross join with the distinct `length(wi.cpe_normalized)` of the live CPE items, join key `WatchlistCPEPrefixSQL("wi") = left(cac.cpe_normalized, l.len)`, and `WatchlistCPEMatchSQL("cac", WatchlistCPEPrefixSQL("wi"))`.
- `<live>` is `wi.watchlist_id = ANY(?) AND wi.org_id = ? AND wi.deleted_at IS NULL`, in every read of `watchlist_items`, the one that collects lengths included.

`source` is a constant chosen by the caller, never user input; the comment says so. Do not change `watchlistExpr` or the evaluator: rule evaluation keeps its form (its own cost is reported separately).

**Tests** (`internal/alert`, database): `TestWatchlistCVESetSQL_MatchesRuleCondition`. On `testutil.NewCorpusDB`, build lists from the corpus itself: for each distinct `(ecosystem, package_name)` an item, also with the ecosystem's base name, the name in upper case and, for PyPI, with `.` and `_` for `-`; for each distinct CPE an item with the full string, one cut after the product and one of 9 characters; every tenth CVE ID. Run lists of 1, 20 and all items, and lists of a single type. For each, compare two sets of IDs from `cves`: those a rule with the same watchlists and the condition `cvss_v3_score gte 0` selects through `dsl.Compile` and `Where`, and those with `cvss_v3_score >= 0 AND cve_id IN (<set over cves>)`. `internal/alert/product_candidate_form_test.go` compares two forms of a condition in this way. The test belongs in `internal/alert`, not in the `dsl` package, which has no database tests. Assert that the compared sets are not empty and not the whole corpus, for at least one list per item type. Also: an item of another org's list, a deleted item, and an ecosystem that is a prefix but not at a colon (`Deb`) match nothing.

### Task 5.2: the digest query

Files: create `internal/store/digest_query.go`; edit `internal/store/queries/cves.sql`, generated code, `notification_delivery.go`, `scheduled_report.go`, tests.

**Today:** `DigestCVEs` is a static sqlc query with one caller in production (`DigestRun.CVEs`); `Store.DigestCVEs` exists for tests.

**Change:** one statement built in Go replaces the static query, so that the period, status, severity and sent-version predicates exist once:
```go
// DigestQuery selects the CVEs of one digest.
type DigestQuery struct {
	Since        time.Time
	Severities   []string        // nil: every severity
	Sent         []DigestSentCVE // versions already sent
	OrgID        uuid.UUID
	WatchlistIDs []uuid.UUID // empty: every CVE
}
```
- Without watchlists: the static query's text as it is.
- With watchlists: `WITH changed AS MATERIALIZED (<the same SELECT without the window count, ORDER BY and LIMIT>) SELECT …, count(*) OVER () AS total_count FROM changed WHERE cve_id IN (<WatchlistCVESetSQL("changed", …)>) <the same ORDER BY and LIMIT>`.
- `sq.Expr` with `sq.Dollar` numbers the arguments, as `dsl_executor.go` does. `DigestCVEsRow` becomes a struct in this file with the same fields. Move the static query's comment along with it.
- Add `cve_id` as the last `ORDER BY` key, so that which 500 are listed is defined.

`RunDueDigest` moves to `withBypassRawTx`, with `s.q.WithTx(tx)` for its sqlc queries, and `DigestRun` keeps the `*sql.Tx`. `DigestRun.CVEs(ctx, q DigestQuery, statementTimeoutMS int)` runs `dsl.PrepareRuleQueryTx`, `SetStatementTimeout` and the statement. It sets `q.OrgID` from the report itself. `Store.DigestCVEs(ctx, q DigestQuery)` stays for the store tests; both call one function that takes the `*sql.Tx`, builds the statement and scans the rows. `DigestRun.HasWatchlistItems(ctx)` reports whether the report's lists have a live item in its org.

**Tests** (store):
- The existing `TestDigestCVEs*` tests pass, with their calls changed to `DigestQuery`.
- `TestDigestCVEs_Watchlists`: one item of each type matches its CVE; severity and scope combine with AND; a CVE that matches but did not change in the period, a rejected one and one in `Sent` are left out; two lists give the union, each CVE once; `TotalCount` is the number that match, with over 500 matches too.
- `TestDigestCVEs_OtherOrgsWatchlist`: org A's report with org B's list matches nothing, in the bypass transaction the worker uses.
- `TestDigestRun_StatementTimeout`: another transaction holds `LOCK TABLE cve_affected_packages IN ACCESS EXCLUSIVE MODE`, so the statement waits, whatever its speed. With a timeout of 200 ms the run fails with SQLSTATE 57014, the report stays due and no delivery is written.

### Task 5.3: the runner

Files: `internal/notify/digest.go`, `worker.go`, `cmd/cvert-ops/main.go` (the `serve` and `worker` constructions), tests. Update the `ABOUTME` line of `digest.go`, which says that the digest runs in the worker's select loop.

- `executeDigestReport` passes the report's watchlists. With a non-empty `watchlist_ids` and `HasWatchlistItems` false, it does not query CVEs and goes on as a run with no match: heartbeat or skip, then advance.
- `digestPayload` gains `Scope string` with tag `json:"scope"`: `all`, `watchlists` or `watchlists_empty`.
- `digestEmptyText` becomes a function of the scope. Its text for `watchlists_empty`, in every renderer on `dev` (email, Slack, and Teams if PR 3 is merged): "This report's watchlists have no items, so no CVE can match." The email's second line reads "Your watchlists are being monitored." for `watchlists`, is left out for `watchlists_empty`, and stays as it is for `all`.
- `WorkerConfig.DigestStatementTimeoutMS`, set from `cfg.DBLongStatementTimeoutMS` in both constructions; `NewWorker` uses 120000 when it is zero. Wherever `DB_LONG_STATEMENT_TIMEOUT_MS` is described (`internal/config/config.go`, `.env.example`, `docker/compose.prod.yml`, PLAN.md), add digests to what it covers.
- In `Start`, the digest ticker starts `runDigest` in a goroutine tracked by `w.wg`, guarded by an `atomic.Bool` so that at most one runs per worker; a tick that finds one running logs at debug level and does nothing. The goroutine gets the worker's `ctx`, not a detached one: shutdown cancels the statement and the report stays due. `RunDigestOnce` stays synchronous. `runDigest` stops its loop when `ctx` is done and does not log a cancelled run as an error. Decide that by `ctx.Err()`, not by the returned error, which can also be SQLSTATE 57014 or `sql.ErrTxDone` after a cancel.

**Tests:**
- `TestWorker_Digest_WatchlistScope`: end to end with a scoped report and two CVEs, one of which matches.
- `TestWorker_Digest_EmptyScope`: table of a list without items, a deleted list and another org's list (written to the row by SQL, since the API refuses it), each with `send_on_empty` true (one heartbeat, `scope` `watchlists_empty`, the text above) and false (nothing sent, report advanced). A CVE that changed in the period is in the database and is never listed.
- `TestWorker_Start_DigestDoesNotBlockClaims`: with a digest held inside its transaction by a lock the test holds, claims go on and `Healthy()` stays true; after the lock is released the digest finishes. Lock the org row with `SELECT … FOR NO KEY UPDATE`: `GetOrgSuspendedForShare` waits for it, while the foreign-key checks of other writers do not, as they would for `FOR UPDATE`. Put the claim and digest tick intervals in unexported `Worker` fields, set to today's 5 and 60 seconds in `NewWorker` and shortened through a hook in `export_test.go`. Wait on conditions (a second claimed delivery, `WaitForLockWait`), not on time.
- `TestWorker_Start_ShutdownCancelsDigest`: the same hold, then cancel: `Start` returns, the report is still due and no error is logged.

### Task 5.4: the API checks ownership

Files: `internal/api/reports.go`, `reports_test.go`, generated files.

- Create and PATCH call `ValidateWatchlistsOwnership` when `watchlist_ids` is sent and not empty, and answer 422 at `body.watchlist_ids` with `errWatchlistsNotOwned`'s message, like `internal/api/alert_rules.go`. The store method counts distinct lists, so a repeated ID is refused too, as for rules.
- `[]` in a PATCH clears the scope. Leaving the field out keeps it, even when a stored list has been deleted since: a rename must not fail because of that.
- Docs of `watchlist_ids`: "CVEs that match at least one item of these watchlists. Empty: every CVE. A digest lists CVEs that changed since the last one, so adding an item does not list CVEs that did not change." Correct the comment `nil = all watchlists`.
- Audit states of create and update gain `watchlist_ids` and `severity_threshold`.

**Tests:** create and PATCH with an own list, another org's, a deleted one, a repeated one, an invalid UUID and `[]`; a rename of a report whose list was deleted succeeds.

### Task 5.5: measure

On the kept full ingest, in the manner of `internal/alert/kept_ingest_measure_test.go` (same build tag), record in the implementation log the elapsed and CPU time of the scoped statement for windows of 1, 8 and 40 days and the whole corpus, with 80 items and 10,000 items, and of the unscoped one. Run it alone on the machine. If the kept ingest is not available where the PR is built, repeat the design's synthetic measurement, say so under "Not verified", and leave the item in PLAN.md §18.

**Accept when:**
- an 8-day window with 10,000 items finishes in under 5 seconds and the whole corpus within `DB_LONG_STATEMENT_TIMEOUT_MS`; otherwise stop and report the plan output;
- `EXPLAIN` shows hash joins on both join keys and no nested loop over `watchlist_items` other than the one that adds the CPE lengths;
- the equivalence test passes.

### Task 5.6: documents

PLAN.md §9.3 (digests apply `watchlist_ids`), §12 (remove "Not built: watchlist scope"; meaning, empty scope, payload `scope`), §12.1 (timeout, goroutine), §18 (remove "digest watchlist scope ignored"). CLAUDE.md and AGENTS.md only if they say otherwise. SPA, if the report pages are on `dev`: a watchlist picker in `ReportFormDialog.vue` (reuse `WatchlistPicker.vue` of the alert rule pages if it is on `dev`), the watchlists on the detail page, and no more of the note there that digests cover all CVEs, which this PR makes false.

---

## Decisions this plan makes beyond the design

- The Slack loop is shared through a small struct instead of an interface: there are two formats and no other implementer.
- PRs 3 and 4 both touch the empty-digest text. Whichever is first defines `digestEmptyText`, and the other uses it.
- The static `DigestCVEs` query moves to Go, so that one text holds its predicates. The alternative, an sqlc query beside a built one, would keep the re-scan rules in two places.
- Tests of `ComputeNextRunAt` and `advanceNextRunAt` are replaced with the functions they test, case by case.

## Review record

| Round | Findings | What changed |
|---|---|---|
| 1 | 9 | Checked names and claims against the code: test names and helpers that exist, the documentation path, the events a deleted list resolves, a CPE test that checks its own premise, a timeout test that does not depend on speed, the length rule after encoding, existing tests that pin changed texts, the setup that generated files need |
| 2 | 7 | The golden SQL file that the CPE change rewrites, resolution notices after a list is deleted, a lock mode that does not block foreign-key checks, a testable seam for the next run, how the equivalence test compares and where it lives, how tests shorten the ticks, a rule condition that is not always true |
| 3 | 7 | Why the schedule loop runs to offset 8, the error text the API shows, how to see the clock-change defect before the function exists, the order and wording of the last lines of a Teams card, where the timeout setting is described, renderers that depend on PR 3, the design's sentence on heartbeat wording |
| 4 | 2 | The files that describe the timeout setting, what remains of `Store.DigestCVEs`. Three statements in the design's source table were cut back to what the pages say |
| 5 | 5 | The SPA pages plan reached `dev` during this review: who joins the two, the 409 fix that both plans held, and the page note that scoped digests make false. That the URL check does not resolve names. Which PR turns the empty text into a function |
| 6 | 0 | Read end to end after the round 5 changes, against the design, the code and the SPA pages plan |
