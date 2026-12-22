# Scheduled report pages

> **Date:** 2026-12-22
> **Commits:** `0af99958`..`6bc815a0` on `claude/spa-reports`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 7

## What was built

| Feature | Files | Description |
|---|---|---|
| Schedule text, labels and request bodies | `web/src/lib/reports.ts`, `web/src/lib/timeZones.ts` | "Weekly on Monday at 08:00, Europe/Berlin", the time zones to choose from, and the bodies of a creation and of a change. |
| Report list and creation | `web/src/views/reports/ReportListView.vue`, `web/src/components/reports/ReportForm.vue`, `ReportFormDialog.vue` | Schedule, next run and status of each report. A creation opens the report's page, where channels are added. |
| Report page | `web/src/views/reports/ReportDetailView.vue` | Settings, both runs in the report's time zone, edit, pause, resume, delete, channels. |
| Form pieces | `web/src/composables/useFormSave.ts`, `web/src/components/identity/SettingsField.vue`, `isUnconfirmed` in `web/src/lib/api/problems.ts` | The same files as on `claude/spa-sso-scim` and `claude/spa-channels`, which were in review at the same time. |

## Key implementation decisions

- **Frequency and weekday are in the form.** The plan was written before weekly digests, and calls reports daily.
- **A change sends only the fields that differ.** The API plans the next run again for every schedule field it is sent, even an unchanged one, and a report that is due then skips that run. After a change that moves the next run, the page says when it is.
- **A weekday that is refused because the report became daily elsewhere** is explained at the field, and the next save sends the frequency with it. The weekday alone would be refused each time.
- **A paused report shows no next run.** The API keeps the time it had, which will not happen: resuming plans another.
- **When the answer to a creation is lost**, the form says that the report may exist and the list behind it loads again. A lost answer to a change or a pause loads the report again.
- **Watchlists are named only in `ReportWatchlistsNote.vue`**, for a stored report that lists some. The form offers neither them nor the AI summary, because digests use neither.
- **The hint at the severity** says that a minimum leaves out CVEs without a severity, which is what `DigestCVEs` does.

## Gotchas discovered

- **A time input shows seconds only when its value has some**, and lets them be edited only with `step="1"`. The form sets both for a stored time with seconds.
- **`Intl.supportedValuesOf('timeZone')` has no UTC in Chromium**, and lists one spelling of a zone, such as `Asia/Calcutta`. The stored zone is added when it is missing.

## Quality checks

- **Web:** `npm run lint`, `npm run type-check` and `npm run build` clean; `npx vitest run`: 79 files, 1220 tests passed.
- **Screenshots:** taken at 1280 and 375 px with invented API answers, in the dark theme and with the light colours. Every text measured has a contrast of at least 4.5 : 1.
- **Against a local server and Postgres:** created a weekly report, added a channel, changed each kind of field, paused, resumed, let one run happen, deleted it.
