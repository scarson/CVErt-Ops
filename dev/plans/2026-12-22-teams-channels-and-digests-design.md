# Design: Microsoft Teams messages, weekly digests and watchlist-scoped digests

Date: 2026-12-22. Status: proposed, not built. Implementation plan: `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`.

Sam asked for three features: notifications in Microsoft Teams, weekly digests, and digests that respect the watchlists a report already stores. AI digest summaries are out of scope.

The design is written against `origin/claude/alert-fanout-impl-7f13e9` (alert fan-out recorded on the event), which changes `internal/notify` and `internal/store` and holds migration 000074. File references are to that branch. Migration numbers here start at 000076.

## 1. Summary

| Topic | Decision |
|---|---|
| Teams | A webhook `format`, `teams`, next to `json` and `slack`. No channel type, no migration. |
| What it posts to | A Teams Workflows (Power Automate) webhook whose trigger accepts "Anyone". Office 365 connectors were retired in May 2026. |
| Body | One message with one Adaptive Card 1.2, at most 10 CVEs per message, feed text in `RichTextBlock` runs, which do not read Markdown |
| 2xx | Means that Microsoft accepted the request, not that a message appeared. Recorded as `succeeded`; the gap is documented and shown by the channel test endpoint. |
| Weekly digests | Two columns, `frequency` and `weekday`; one function computes the next run from the stored schedule |
| Watchlist scope | A digest lists the changed CVEs that match a live item of the report's watchlists, by the conditions alert rules use, in a statement shaped for a large window |
| Before those | Three small defects: email with no `To`, deleted watchlists that still match, CPE items that match wrongly |

## 2. What was checked first

- **Report channel joins.** The brief asked for a fix of `ListChannelsForReport` and `ListActiveChannelsForDigest`, which join `notification_channels` on the ID alone. The fan-out branch already joins on the ID and the org (commit `9d176665`, tests in `internal/store/report_channel_test.go`). No work is left; the plan only checks that the fix reached `dev`.
- **Email.** `EmailSend` (`internal/notify/email.go`) puts every recipient in Bcc and writes no `To` header, also for account mail to one person. Section 3.
- **Watchlist matching.** Two defects affect alerts today and would affect scoped digests. Section 4.

## 3. Email recipients

- One recipient: `To` holds the address. Nothing is disclosed, since the only reader is that recipient.
- Several recipients: one message, all of them in Bcc as today, and the header `To: undisclosed-recipients:;`. That is the empty group RFC 5322 (section 3.4) defines, so the header is present and names nobody.

One message per recipient was rejected: a failure halfway would make the retry send again to those already served, because a delivery has one status for the whole channel.

Checked with go-mail v0.7.3 in a scratch program: `SetGenHeader(mail.Header("To"), "undisclosed-recipients:;")` writes that header unchanged, `GetRecipients` still returns only the Bcc addresses, and no `Bcc` header is written.

## 4. Two watchlist matching defects

Both are in conditions that alert rules, the alert event listing and scoped digests share.

**A deleted watchlist still matches.** `SoftDeleteWatchlist` (`internal/store/queries/watchlist.sql`) sets only `watchlists.deleted_at`. The items stay live, and `watchlistExpr` (`internal/alert/dsl/compiler.go`) checks only the items' `deleted_at`. A rule bound to a deleted list keeps alerting on a list nobody can see or edit. Migration 000018 states the intent: "Deleted watchlist IDs silently match nothing".

Fix: `DeleteWatchlist` soft-deletes the list's live items in the same transaction, after the list row. Item writers lock the list row first (`LockWatchlist`), so an insert either commits before the delete and is deleted with the rest, or finds no live list. Retention (PLAN.md §21.2) then removes the items as it removes any deleted item. The alternative, joining `watchlists` in every matcher, puts the rule in several places and adds a join to a hot query.

There is no backfill for lists deleted earlier, because the project has no users beyond dev testers.

**A CPE item is matched with `LIKE`.** `WatchlistCPEMatchSQL` compares with `cpe_normalized LIKE (item || '%')`. In a `LIKE` pattern a backslash escapes the next character, and `_` matches any character. CPE 2.3 names use both. Checked on PostgreSQL 18:

| Item | Stored CPE | `LIKE` | Should be |
|---|---|---|---|
| `cpe:2.3:a:gnu:g\+\+:` | `cpe:2.3:a:gnu:g\+\+:9.1` | no match | match |
| `cpe:2.3:a:x:foo_bar:` | `cpe:2.3:a:x:foo-bar:1` | match | no match |

The first row is a missed alert: an item whose name has an escaped character never matches, and nothing reports it. PLAN.md §9.2 defines the rule as "startsWith on normalized CPE string". Fix: `starts_with(stored, item)`. Section 7.3 also depends on this fix.

## 5. Microsoft Teams

### 5.1 What Microsoft supports today

Read on 2026-12-22. "Updated" is the date the page itself gives.

| Fact | Source |
|---|---|
| "Office 365 Connectors in Teams, including connector-based Incoming Webhooks, were retired in May 2026." The replacement is the Workflows app, with the trigger "When a Teams webhook request is received". Workflows belong to a user and can lose their owner. | [Create webhooks using Workflows](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook), updated 2026-10-28; [retirement post](https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/), last update 2026-04-14 |
| Body: `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{…AdaptiveCard…}}]}`. The sample card is version 1.2. Every native element works except `Action.Submit`. | [Create and send messages](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using), updated 2026-12-14 |
| Teams supports Adaptive Cards up to version 1.6 | [Card types](https://learn.microsoft.com/en-us/microsoftteams/platform/task-modules-and-cards/cards/cards-reference), updated 2026-12-22 |
| Message size: 28 KB for a webhook message, about 28 KB for the connector's post actions | Same webhook page; [Teams connector](https://learn.microsoft.com/en-us/connectors/teams/), updated 2026-12-18; [card formatting](https://learn.microsoft.com/en-us/microsoftteams/platform/task-modules-and-cards/cards/cards-format), updated 2026-12-22 |
| Rate: more than 4 requests a second are throttled. Separately, Flow bot operations, which post the card, are limited to 25 per 300 seconds per connection. For "a connector or an Incoming Webhook … on a channel": 4 per second, 60 per 30 seconds, 100 per hour, 150 per 2 hours, 1,800 per day; the page does not say whether this applies to Workflows. | Webhook page; Teams connector; [rate limiting for connectors](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using#rate-limiting-for-connectors) |
| The trigger accepts "Anyone", any user in the tenant, or named users. The last two need an Entra token. With "Anyone", a request that carries an authentication token header fails. | Teams connector; [OAuth for HTTP triggers](https://learn.microsoft.com/en-us/power-automate/oauth-authentication), updated 2026-10-31 |
| For flows that Microsoft moved to its current architecture, trigger URLs on `logic.azure.com` stop working from 2025-11-30. A URL can be longer than 255 characters. | [Trigger troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/power-platform/power-automate/flow-run-issues/triggers-troubleshoot), updated 2026-08-11 |
| A request-triggered workflow without a Response action answers `202 Accepted` at once | [Azure Logic Apps, callable endpoints](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-http-endpoint), updated 2026-07-10 |
| A flow that fails continuously for 14 days is turned off. One not triggered for 90 days "might be turned off". | [Power Automate limits](https://learn.microsoft.com/en-us/power-automate/limits-and-config), updated 2026-12-16 |
| `TextBlock` reads a Markdown subset, including `[title](url)`. "RichTextBlock does not support markdown". | [Text features](https://learn.microsoft.com/en-us/adaptive-cards/authoring-cards/text-features), updated 2021-03-10 |
| A mention needs `<at>name</at>` in the text and a matching entry in the card's `msteams.entities` | Card formatting |

Not from an official page: the host of the current URLs. Secondary sources show `https://<environment>.<nn>.environment.api.powerplatform.com[:443]/powerautomate/automations/direct/…/workflows/<id>/triggers/manual/paths/invoke?api-version=…&sig=…`; Microsoft's page confirms only the `/direct/workflows/…` part of the path. The Teams connector's own example still shows `https://xxxxx.logic.azure.com:443/…`. The code therefore must not depend on the host being one of these (5.3).

That the `202` rule holds for the Teams trigger is an inference: the page describes Logic Apps request triggers, which Power Automate runs on, and the Teams template has no Response action.

### 5.2 A format, not a channel type

A Workflows webhook is an HTTPS POST to a secret URL, which is what a webhook channel already is. It needs the same SSRF-safe client, redirect refusal, retries, test endpoint, tier gate, header rules and URL masking. Only the body and the pacing differ, as for Slack. A channel type would repeat the validation, the masking and a migration of the type constraint, for no difference a user sees.

### 5.3 Choosing the format

- `format: "teams"` is always explicit. It is never guessed from the URL, because a Power Automate URL can also start a flow that expects the CVErt Ops JSON body.
- When a config for a Power Automate host leaves `format` out, the API answers 422 at `body.config.format`, asking for `teams` or `json`. Defaulting to `json` would be accepted with a `202`, and nothing would appear in Teams. The hosts are those that end in `.logic.azure.com` or `.api.powerplatform.com`.
- `teams` is accepted for any host that passes the SSRF checks, so a gateway in front of the workflow works.

### 5.4 The message

Each message is one card:

- `type` `AdaptiveCard`, `version` `1.2` (the first with `RichTextBlock`, and the version of Microsoft's sample), `msteams.width` `Full`.
- A heading: the rule or report name and the count, as Slack shows them.
- For each CVE, a `Container` with a separator line: the CVE ID, a line with severity, CVSS v3, EPSS, exploit and CISA KEV markers, a resolution's reason, and the description on one labelled line. Severity is a text label, coloured with the element's `color`.
- A last line, "Message k of n", when there are several, and for a digest the number of CVEs not shown.

**Untrusted text.** Feed text, rule names and report names go only into `TextRun` items of a `RichTextBlock`. That element does not read Markdown, so a description cannot add a link, bold text or a list, and no escaping scheme has to be kept correct. Teams on iOS and tablets did render Markdown there in 2024 ([report](https://techcommunity.microsoft.com/discussions/teamsdeveloper/teams-adaptive-card-textrun-is-rendering-markdown/4079224); Microsoft wrote in 2025 that it "seems to be fixed"), so a space is put into every `](` as well, which breaks a titled link. Hidden and control characters are replaced with the helper the Slack renderer uses, and text is cut between whole characters.

The only `TextBlock` is the linked CVE ID. Its text is `[CVE-2026-1234](<EXTERNAL_URL>/cves/CVE-2026-1234)`, written only when the ID matches the strict pattern Slack uses (`slackLinkableCVEID`) and the base URL is set. `(`, `)` and spaces in the base URL are percent-encoded. Any other ID is a `TextRun`.

**Mentions.** The renderer never writes `msteams.entities`, so `<at>…</at>` in a description is shown as text.

Escaping Markdown in `TextBlock`s was rejected: Microsoft documents no escape character for the subset.

**Checked with Microsoft's renderer.** A prototype card of this shape was parsed as version 1.2 and rendered with the `adaptivecards` npm package 3.0.6, with a Markdown processor installed and `[click](https://evil.example) <at>everyone</at> **bold** ${body('x')} @{triggerBody()} {{DATE(2020-01-01T00:00:00Z)}}` in every feed field. There were no parse or validation errors, the only link was the CVE's own, and the text was shown as written with one exception: the renderer replaced `{{DATE(…)}}` with a formatted date, also inside a `TextRun`. That adds no link or mention, so it is left alone. Teams' own clients may render differently; section 10 has the real check.

### 5.5 Size

- At most 10 CVEs per message. Text is cut to 200 units for a description, 100 for a reason, 64 for an ID, 32 for a severity and 150 for the heading's name.
- Microsoft does not say whether the 28 KB count UTF-8 or UTF-16 bytes, so both must fit. A unit is therefore a UTF-16 code unit of the JSON-encoded text: a character outside the Basic Multilingual Plane counts 2, and so do `"` and `\`. Counting runes is not enough. In the prototype, 200 runes of emoji gave 23,305 UTF-8 bytes but 32,730 UTF-16 bytes.
- When the base URL is longer than 200 bytes, CVE IDs are not linked.
- With these limits the worst case in the prototype (10 resolutions, every field at its limit) was 18,835 UTF-8 bytes and 23,790 UTF-16 bytes. A test builds that case and requires at most 25,000 bytes by either count, which leaves room for what the workflow adds. If it fails, cut the description further, not the number of CVEs.
- Alerts and resolutions send every CVE, in as many messages as needed. A Teams digest lists at most 25 CVEs, like the email, and then says how many more there are. The 500 CVEs a digest payload can hold would be 50 posts in a channel over 45 minutes.

A card that is too large fails inside the workflow, after the `202`, so this limit has to be right before sending.

### 5.6 Sending and pacing

The Slack chunk loop (`internal/notify/slack_delivery.go`) already sends messages in order, records each in its own transaction, renews the claim before each send and resumes after a failure. It becomes the loop for both formats, and takes from the format the renderer, the CVEs per message, the pacer and the attempt budget. `chunkDestination` hashes the format, the URL and the format's own CVEs per message, so Slack's stored values do not change.

Teams gets its own pacer at one message per 50 seconds per URL. That keeps to the 25 per 300 seconds the card-posting step allows and to the hourly and daily limits of the connectors page, which may or may not apply to Workflows. More would be accepted and then fail or queue inside the workflow, where CVErt Ops cannot see it.

An org has five delivery slots by default (PLAN.md §11.2). A Teams delivery that slept 50 seconds between messages would hold one for minutes. The Teams attempt budget is therefore 5 seconds, shorter than the interval: an attempt sends one message, finds that the next slot is past its budget and returns to `pending`, due when the slot is free. The loop does this already and counts no attempt for it. An alert of 45 CVEs is 5 messages and takes about 4 minutes.

As for Slack, the pacer is per process, so two processes together can send twice the rate. Microsoft counts per connection, so workflows that use the same connection share the 25, which CVErt Ops cannot see.

### 5.7 Success, failure and retries

| Answer | Meaning | Treatment |
|---|---|---|
| 2xx, normally `202` | The workflow run was accepted. Whether it posted is visible only in the run history. | `succeeded` |
| 429 | The trigger is throttled | Existing retry, honouring `Retry-After` |
| Any other status, a timeout | Not accepted | Existing retry, then `failed` |

**A failure can come back as a 2xx, and it cannot be detected.** The answer is sent before the card is posted, so it holds nothing to inspect. The retired connectors behaved differently: they answered 200 with a body such as "Microsoft Teams endpoint returned HTTP error 429". Scanning bodies for that text would serve only a service that has been switched off, so it is not done.

The gap is handled by:
- keeping the failures that can be prevented from happening: size, pacing, a card without unsupported elements, an explicit format;
- saying so. For a Teams channel, a successful `POST …/channels/{id}/test` also returns `note`: "Microsoft accepted the test message. Check that it appeared in Teams: a workflow that fails after accepting a request is not reported to CVErt Ops." PLAN.md §11.2 and the API description of `format` say the same;
- the digest heartbeat, which shows once per period that the channel works, and which also keeps a quiet workflow from reaching the 90 days without a trigger.

### 5.8 Authentication and signing

- The URL is the credential: it carries the signature (`sig`). It is already masked in the API and the audit log, and left out of errors that org members read.
- Only the "Anyone" option is supported. The tenant options need CVErt Ops to hold an Entra application and fetch tokens, which is a feature of its own.
- The HMAC headers are sent as for every webhook. Workflows ignores them and cannot verify them. Leaving them out for one format would add a branch to a security path and gain nothing. A custom `Authorization` header is not refused, but the API text says that it makes an "Anyone" workflow fail.

## 6. Weekly digests

### 6.1 Schedule model

`scheduled_reports` gains two columns:

| Column | Definition |
|---|---|
| `frequency` | `TEXT NOT NULL DEFAULT 'daily'`, `CHECK (frequency IN ('daily', 'weekly'))` |
| `weekday` | `TEXT NULL`, `CHECK (weekday IN ('monday', …, 'sunday'))` |
| table constraint | `CHECK ((frequency = 'weekly') = (weekday IS NOT NULL))` |

The table constraint is written as an equality on purpose. `frequency = 'weekly' AND weekday IN (…) OR …` evaluates to NULL for a weekly row with no weekday, and a CHECK accepts NULL.

Existing rows become daily through the default. Weekday names are stored as the API spells them, as `severity_threshold` is. A cron expression, several weekdays, "every N days" and monthly digests were rejected: nobody asked for them, and `frequency` leaves room for more values.

### 6.2 Next run

One function computes the next run from the stored schedule: the first occurrence of `scheduled_time`, in the report's time zone and on the report's weekday when weekly, that is strictly after a given instant. It replaces `ComputeNextRunAt` and `advanceNextRunAt`.

- On create, a schedule change or unpausing, the instant is now.
- After a run, it is the later of now and the report's current `next_run_at`. Using now alone would be wrong: reports are claimed by the database's clock, and a worker whose clock is two seconds behind would compute the slot it has just run and send the digest twice.

**Daylight saving.** The slot is built from the calendar date and the stored time each time. Results from a scratch program with this algorithm:

| Schedule | Around the change | Result |
|---|---|---|
| Daily 02:30, New York, 2026-03-08, a time that does not exist that day | 7, 8, 9 March | 02:30 EST, 01:30 EST, 02:30 EDT |
| Daily 01:30, New York, 2026-11-01, a time that occurs twice | 31 Oct, 1, 2 Nov | 01:30 EDT, 01:30 EDT, 01:30 EST |
| Weekly Monday 09:00, New York | 9 March | 09:00 EDT |
| Weekly Sunday 00:30, Havana, 2026-03-08, a time that does not exist that day | 8, 15 March | Saturday 23:30 CST, Sunday 00:30 CDT |

One run per calendar day or week in every case. On the day of a missing time, Go picks one of the two readings, an hour early here. The Havana row is why the weekday is taken from the calendar date and not from the computed instant.

This also fixes a defect. `advanceNextRunAt` adds a day to the previous instant, so a daily report at 02:30 New York time moves to 01:30 on 2026-03-08 and stays there for good.

**Missed runs** (PLAN.md §12.1): unchanged. One run on recovery, covering everything since `last_run_at`, then the next future slot. For a weekly report that slot can be almost a week away.

**Heartbeat:** once per period, so weekly for a weekly report. Its text names no period, because a run after an outage covers more than one: "No new or changed CVEs matched this report since its last run." The email's title is "Weekly Digest" or "Daily Digest".

### 6.3 API

- `frequency` (`daily`, `weekly`) and `weekday` on create, PATCH and every report response. Both are optional in a request. `weekday` is absent from the response of a daily report.
- Create without `frequency` makes a daily report. Weekly needs `weekday`; daily refuses it. Both errors are 422 at `body.weekday`.
- PATCH applies the same rule to the result. Changing to daily clears the weekday unless the request also sends one, which is refused. A change of frequency or weekday recalculates `next_run_at`.
- PATCH writes `next_run_at` only when it recalculated it. Today it writes back the value it read, so a rename that overlaps a digest run restores the old `next_run_at`, and the digest is sent again.
- A PATCH to a name that is taken answers 409, as create does. On `dev` it answers 500; the SPA pages plan fixes this too, so whichever comes first does it.

The digest payload gains `frequency`, so that renderers and webhook consumers can name the period.

## 7. Watchlist scope

### 7.1 Meaning

A digest lists the CVEs that:
1. changed in the period (`date_modified_canonical`, with the re-scan window and the sent versions as today),
2. are not rejected or withdrawn,
3. meet the severity threshold, and
4. match at least one live item of at least one of the report's watchlists, in the report's org.

The conditions are combined with AND, as an alert rule combines its watchlists with its conditions (PLAN.md §9.3).

- **Package, CPE and CVE items** match exactly as they do for alert rules (PLAN.md §9.2), through the same SQL conditions.
- **No watchlists** (null or empty `watchlist_ids`): the whole corpus, as for alert rules (PLAN.md §9.3) and as every digest behaves today. A comment in `internal/api/reports.go` reads "nil = all watchlists"; nothing else in the code or PLAN.md supports that reading, and the comment is corrected.
- **Watchlists with no live item**, because they are empty, were deleted or belong to another org: nothing matches. The scope never widens to the whole corpus. The heartbeat then says so: "This report's watchlists have no items, so no CVE can match." With `send_on_empty` false nothing is sent.
- **Adding an item does not bring in old CVEs.** A digest reports changes. A CVE item listed for an unchanged CVE alerts through a rule (PLAN.md §9.2) but appears in a digest only when the CVE next changes.

Existing reports that store `watchlist_ids` start to be filtered. That is what their owners asked for when they set the field.

The payload gains `scope`: `all`, `watchlists` or `watchlists_empty`.

### 7.2 Org isolation

- Digests run in a bypass-RLS transaction, so the statement itself carries `wi.org_id = <report's org>` on every item read, as the alert matcher does. A foreign watchlist ID in a report matches nothing.
- Create and PATCH check that the watchlists belong to the org, with `ValidateWatchlistsOwnership` and the message alert rules use. Today the reports API accepts any UUID.

### 7.3 The statement

The alert matcher is `watchlistExpr`: three correlated `EXISTS` joined by OR, evaluated per CVE. It suits a few candidates. A digest has thousands, and the cost of the package and CPE branches is the number of items times the number of affected rows, because neither join condition gives the planner an equality to hash on.

It was measured on a synthetic corpus (appendix) on PostgreSQL 18, with JIT and parallel query off as rule statements run. The machine was heavily loaded, so the table gives CPU seconds and not elapsed time.

| Window | Watchlist | Alert matcher | Proposed statement |
|---|---|---|---|
| 1 day, 5,000 CVEs | 80 items | 7.4 s | 0.8 s |
| 1 day, 5,000 CVEs | 10,000 items | 37 s | 0.7 s |
| 8 days, 25,000 CVEs | 80 items | cancelled after 120 s elapsed | 1.1 s |
| 8 days, 25,000 CVEs | 10,000 items | cancelled after 120 s elapsed | 1.1 s |
| 8 days, 25,000 CVEs | 1,500 CPE items of 80 lengths | not run | 3.4 s |
| 40 days, 300,000 CVEs | 10,000 items | not run | 12.5 s |
| whole corpus, 1,000,000 CVEs | 80 / 10,000 items | not run | 9.5 s / 19.8 s |
| whole corpus, no scope | none | 2.0 s | not applicable |

The default statement timeout is 14 s. With the alert matcher, a weekly digest with a small watchlist would time out, stay due and grow its window with every retry.

**The proposed statement** collects the changed CVEs once and builds the set of matching IDs from them, which is the form implementation-pitfalls.md DB-27 (predicates over child tables) prescribes:

```sql
WITH changed AS MATERIALIZED (
    SELECT … FROM cves WHERE <period, status, severity, versions already sent>
)
SELECT …, count(*) OVER () AS total_count
FROM changed
WHERE cve_id IN (
    SELECT wi.cve_id FROM watchlist_items wi WHERE <live items of the lists in the org> AND wi.item_type = 'cve'
    UNION ALL
    SELECT cap.cve_id
    FROM changed ch
    JOIN cve_affected_packages cap ON cap.cve_id = ch.cve_id
    JOIN watchlist_items wi
      ON <pypi fold of cap.package_name> = <pypi fold of wi.package_name>   -- join key
     AND <WatchlistPackageMatchSQL>
    WHERE <live items …> AND wi.item_type = 'package'
    UNION ALL
    SELECT cac.cve_id
    FROM changed ch
    JOIN cve_affected_cpes cac ON cac.cve_id = ch.cve_id
    CROSS JOIN (SELECT DISTINCT length(cpe_normalized) AS len FROM watchlist_items … ) l
    JOIN watchlist_items wi
      ON <WatchlistCPEPrefixSQL> = left(cac.cpe_normalized, l.len)          -- join key
     AND <WatchlistCPEMatchSQL>
    WHERE <live items …> AND wi.item_type = 'cpe'
)
ORDER BY … LIMIT 500
```

**It is not a second matcher.** What decides a match is still `WatchlistPackageMatchSQL` and `WatchlistCPEMatchSQL`, which the evaluator and the alert event listing use. The two added equalities only let the planner hash, and each is implied by the condition beside it:
- Two package names that are equal under either folding rule are also equal under the PyPI rule, which folds further.
- A stored CPE that starts with an item's prefix (its CPE in lower case) equals that prefix when cut to its length. This holds for `starts_with` and not for `LIKE`, so the fix in section 4 comes first.

The function lives in `internal/alert/dsl` beside `watchlistExpr`, and a test compares the two over the golden corpus with items of every type. In the measurement both forms returned the same 74 CVEs for a two-hour window.

### 7.4 Running it

- The digest transaction runs with `dsl.PrepareRuleQueryTx` (JIT and parallel query off) and the statement timeout `DB_LONG_STATEMENT_TIMEOUT_MS` (default 120 s), which activation scans use for the same reason. The first digest after an initial ingest can cover the whole corpus, 2.6 million CVEs on the kept full ingest. Scaling the measurement gives about 50 s of CPU time for that case with 10,000 items.
- Digest ticks leave the worker's select loop for a goroutine, one at a time, because the loop also claims deliveries every 5 seconds and `/readyz` reports it unhealthy after 10. A tick that finds the previous one still running does nothing. Shutdown cancels the run, which rolls back and leaves the report due.
- No index is added. The statement reads the corpus through `cves_date_modified_canonical_cve_id_idx` and otherwise hashes.

**Known limit.** The run holds a row lock on the report and a share lock on the org for its duration. A PATCH or DELETE of the report, or any change of the org row (suspend, rename, tier), waits for the run to end. If it waits more than 14 seconds, it fails with a statement timeout and must be repeated. Runs that long need a window of several hundred thousand CVEs.

## 8. Not built, on purpose

Entra-authenticated workflows; a Teams app or bot; MessageCard bodies; mentions; card buttons; reading 2xx bodies; per-watchlist sections in a digest; digests of newly listed CVEs; several weekdays, monthly or cron schedules; one email per recipient; the SPA pages themselves (`dev/plans/2026-12-22-spa-admin-pages-design.md`; the plan says who adds the fields of this design to them).

**Seen and not addressed: the cost of the alert matcher.** Section 7.3 leaves `watchlistExpr` as it is. The batch evaluator gives it up to 5,000 candidates at a time, the size at which it took 7.4 s of CPU for 80 items and 37 s for 10,000. A rule bound to a large watchlist may therefore run into its statement timeout. This was measured on the statement alone, not on the evaluator. If it is confirmed there, the function of section 7.3 could serve the batch path too, as a change of its own.

## 9. Decisions for Sam to review

None of these blocks the work. Each is settled as described unless you say otherwise.

1. **A Teams 2xx counts as delivered**, although the workflow can still fail (5.7). The alternative is a separate status such as `accepted`, which every consumer of the delivery log would have to learn and which would say the same for every Teams delivery.
2. **`format` must be explicit for Power Automate hosts** (5.3): omitting it is a 422 instead of a silent `json`.
3. **A Teams digest lists 25 CVEs**, like email, where Slack lists up to 500 (5.5).
4. **Deleting a watchlist stops the alert rules bound to it from matching** (section 4). Today they keep matching the list's items unseen. The next batch run also resolves the open events that its CVE items caused, and sends the resolution notices, as when the list is emptied. No backfill for lists deleted earlier.
5. **Reports that already store `watchlist_ids` start to be filtered** (7.1), and a report whose lists are all empty or deleted reports nothing instead of everything.
6. **A report with no `watchlist_ids` covers the whole corpus** (7.1), not "all of the org's watchlists", which a code comment suggests. An org that wants the latter lists them.
7. **A digest does not include unchanged CVEs that were just added to a watchlist** (7.1).
8. **Weekly means one weekday** (6.1).
9. **A run at a time that daylight saving skips goes out up to an hour early that day** (6.2).

## 10. Not verified

- Nothing was sent to a real Teams workflow. The card, the `202`, the 28 KB limit and the limits behind the 50-second pace come from Microsoft's pages. The plan has a manual check in a real tenant, including a card with hostile text, `${…}` and `@{…}` sequences, before the feature is announced.
- The card was rendered with the npm package, not in a Teams client.
- What a turned-off or deleted workflow answers is not documented. Any status other than 2xx is retried and then reported as failed.
- The measurements used synthetic data, in which 2% of the CVEs have 60 package rows. The plan repeats them on the kept full ingest.

## Appendix: the measured corpus

PostgreSQL 18 (`postgres:18-alpine`, 512 MB shared buffers), migrations up to 000073. 1,000,000 CVEs: 5,000 changed in the last day, 25,000 in 8 days, 300,000 in 40 days. 1,780,000 package rows over 8 ecosystems and 60,000 names with a skewed distribution (one CVE in 50 has 60 rows). 1,760,000 CPE rows over 8,000 vendors (one CVE in 100 has up to 80 rows). Watchlists: 60 package and 20 CPE items; 8,000 package, 1,500 CPE and 500 CVE items; none; 1,500 CPE items of 80 different lengths. CPU time is `user` from `log_executor_stats`, one or two runs per cell, on a 4-core machine with a load average between 20 and 32.
