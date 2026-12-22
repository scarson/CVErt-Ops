# Notification channel pages and delivery log

> **Date:** 2026-12-22
> **Commits:** `098d80c1`..`292ad43e` on `claude/spa-channels`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 6

## What was built

| Feature | Files | Description |
|---|---|---|
| Names in the delete refusal | `internal/api/channels.go`, `internal/store/notification_channel.go` | The 409 of a channel delete names up to five alert rules and five reports that use the channel. One query reads both. |
| Test errors | `internal/api/channels.go` | A failed channel test answers with the text an organization may see. The mail server's address and replies, and database errors, go to the log. |
| Channel config as form fields | `web/src/lib/channelConfig.ts` | Reads the masked config into drafts, writes the whole config back, and places server errors at their fields. |
| Channel list and creation | `web/src/views/channels/ChannelListView.vue`, `web/src/components/channels/` | A webhook channel's signing secret is shown once, then the channel's page opens. |
| Channel page | `web/src/views/channels/ChannelDetailView.vue`, `ChannelSigning.vue`, `ChannelTest.vue` | Settings, how a receiver checks signatures, rotation and clearing of the secret, test, delete, deliveries. |
| Delivery log | `web/src/components/channels/DeliveryLog.vue`, `web/src/views/channels/DeliveryLogView.vue` | Filters in the URL, 50 per page, payload as text, "Send again" for failed deliveries. |

## Key implementation decisions

- **Stored secrets are never placed in an input.** A kept header value reads "Unchanged" and the URL shows its masked form with "Change URL". When the scheme, host or port changes, the server does not keep the values, so the form asks for each one again.
- **A failed rotation loads the channel again.** The answer can be lost after the server has rotated. The dialog then says that another rotation stops the previous secret.
- **A delivery sent again is not offered again until the list shows a different version of it** (`updated_at`), so a failed refresh cannot lead to a second send.
- **The test's 502 is an answer.** Its body is read as a result only if it has `success`; the page of a proxy in between gets the general message.
- **The payload of an open row is as wide as the visible part of the table** (`100cqw`, sticky), because the table scrolls sideways on a narrow screen.

## Gotchas discovered

- **Focus after a control removes itself:** the dialog gives focus back to the button that opened it. "Clear previous secret" is gone by then, so the page moves focus to "Rotate secret".
- **Route-loaded pages in specs:** the first test of a file can exceed its time limit on a busy machine while a page is transformed. `web/src/views/channels/__tests__/page.ts` imports the pages up front.

## Quality checks

- **Web:** `npm run lint`, `npm run type-check` and `npm run build` clean; `npx vitest run`: 79 files, 1268 tests passed.
- **Go:** the store and API tests of the changed functions passed locally; `golangci-lint` 0 issues on `internal/api` and `internal/store`. CI runs the whole suites.
- **Screenshots:** taken at 1280 and 375 px with invented API answers.
