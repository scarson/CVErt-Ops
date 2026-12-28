# Notification channel pages and delivery log

> **Date:** 2026-12-22
> **Commits:** `098d80c1`..`220f21b7` on `claude/spa-channels`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 6

## What was built

| Feature | Files | Description |
|---|---|---|
| Names in the delete refusal | `internal/api/channels.go`, `internal/store/notification_channel.go` | The 409 of a channel delete names the alert rules and reports that use the channel, at most five in total, then how many more there are. One query reads both. |
| Test errors | `internal/api/channels.go` | A failed channel test answers with the text an organization may see. The mail server's address and replies, and database errors, go to the log. |
| Channel config as form fields | `web/src/lib/channelConfig.ts` | Reads the masked config into drafts, writes the whole config back, and places server errors at their fields. |
| Channel list and creation | `web/src/views/channels/ChannelListView.vue`, `web/src/components/channels/` | A webhook channel's signing secret is shown once, then the channel's page opens. |
| Channel page | `web/src/views/channels/ChannelDetailView.vue`, `ChannelSigning.vue`, `ChannelTest.vue` | Settings, how a receiver checks signatures, rotation and clearing of the secret, test, delete, deliveries. |
| Microsoft Teams | `WebhookConfigFields.vue`, `TeamsNotes.vue`, `ChannelTest.vue` | A hint at the format, a required format for a Power Automate address, what a user must know on the channel's page, and the note of a successful test. |
| Delivery log | `web/src/components/channels/DeliveryLog.vue`, `web/src/views/channels/DeliveryLogView.vue` | Filters in the URL, 50 per page, payload as text, "Send again" for failed deliveries. |

## Key implementation decisions

- **Stored secrets are never placed in an input.** A kept header value reads "Unchanged" and the URL shows its masked form with "Change URL". When the scheme, host or port changes, the server does not keep the values, so the form asks for each one again.
- **A lost answer (502 to 504, no connection, a body cut short) is not a failure.** Creating, rotating or clearing may have worked. The page loads the channel or list again and says so. The rotation dialog warns that another rotation stops the secret receivers have.
- **The form saves through `useFormSave`** and notes in the request it passes whether an answer came back, which the composable does not report. The URL and format fields do not use `SettingsField`: the URL is focused by its ID, and the format's hint is a live region.
- **Signing secrets are dropped when the active organization changes**, which includes signing out, and not only when the dialog closes.
- **Receivers that check no signature** (Teams, `hooks.slack.com`) get no signature help, and the secret of a channel just created is not shown. Rotation stays, because a secret that cannot be decrypted stops the channel until it is rotated.
- **No "Send again" for a deleted channel.** The worker cannot load the channel, so the delivery fails again and counts towards the hourly limit.
- **A delivery sent again is not offered again until the list shows a different version of it** (`updated_at`), so a failed refresh cannot lead to a second send.
- **The test's 502 is an answer.** Its body is read as a result only if it has `success`; the page of a proxy in between gets the general message.
- **The payload of an open row is as wide as the visible part of the table** (`100cqw`, sticky), because the table scrolls sideways on a narrow screen.

## Gotchas discovered

- **Focus after a control removes itself:** the dialog gives focus back to the button that opened it. "Clear previous secret" is gone by then, so the page moves focus to "Rotate secret".
- **Long names in `ConfirmDialog`:** a name of 255 characters without a space pushed Cancel out of the window. The dialog wraps text and scrolls.
- **Route-loaded pages in specs:** the first test of a file can exceed its time limit on a busy machine while a page is transformed. `web/src/views/channels/__tests__/page.ts` imports the pages up front.

## Quality checks

- **Web:** `npm run lint`, `npm run type-check` and `npm run build` clean; `npx vitest run`: 89 files, 1793 tests passed.
- **Go:** the store and API tests of the changed functions passed locally; `golangci-lint` 0 issues on `internal/api` and `internal/store`. CI runs the whole suites.
- **Real server:** the pages were run in Chromium at 1280 and 375 px against a local server, database and webhook receiver, in every role and with a suspended organization. The receiver checked both signatures. Nothing was sent to Teams, Slack or a mail server.
