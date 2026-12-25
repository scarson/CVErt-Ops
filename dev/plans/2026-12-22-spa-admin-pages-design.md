# Design: SPA pages for alert rules, channels, reports, saved searches, SSO and SCIM

Date: 2026-12-22. Author: Claude, for Sam. Status: draft for review. Plan: `dev/plans/2026-12-22-spa-admin-pages-plan.md`.

## 1. Goal and scope

The REST API manages alert rules, notification channels, scheduled reports, saved searches, and SSO and SCIM settings. The SPA has no pages for them (PLAN.md §18, "Planned and not built"; §20.2). This design adds those pages over the existing operations.

In scope: list, create, edit, delete and the area-specific actions for the five areas; the history an area needs to be usable (alert events of a rule, deliveries of a channel, an org delivery log); the shared pieces under them; and the small API fixes the pages need (section 11).

Not in scope: AI natural-language search and summaries, the org audit log page, API keys, billing, SSO sign-in on the login page (section 12, question 1), a failed-delivery badge in the navigation (it needs a health endpoint that does not exist, `dev/deferred-features.md` §1.5), a permission matrix (§3.1 there), and anything the API does not support.

No new dependency. reka-ui, VueUse, vue-sonner, lucide and openapi-fetch cover everything here.

Terms: *page* is a routed view. *Slice* is one pull request of the plan. *DSL* is the alert rule language of `internal/alert/dsl` (PLAN.md §10).

## 2. Routes, titles and navigation

All routes use `layout: 'authenticated'`, `requiresAuth: true`, `requiresOrg: true`, and lazy-loaded views, as the existing ones do. As on existing pages, the active org comes from the auth store, not the URL.

| Path | Route name | `meta.title` | Read role | Area |
|---|---|---|---|---|
| `/alert-rules` | `alert-rules` | Alert Rules | viewer | rules |
| `/alert-rules/new` | `alert-rule-new` | New Alert Rule | member | rules |
| `/alert-rules/:id` | `alert-rule-detail` | Alert Rule | viewer | rules |
| `/alert-rules/:id/edit` | `alert-rule-edit` | Edit Alert Rule | member | rules |
| `/saved-searches` | `saved-searches` | Saved Searches | viewer | saved searches |
| `/saved-searches/new` | `saved-search-new` | New Saved Search | member | saved searches |
| `/saved-searches/:id` | `saved-search-detail` | Saved Search | viewer | saved searches |
| `/saved-searches/:id/edit` | `saved-search-edit` | Edit Saved Search | member | saved searches |
| `/reports` | `reports` | Reports | viewer | reports |
| `/reports/:id` | `report-detail` | Report | viewer | reports |
| `/settings/channels` | `channels` | Notification Channels | viewer | channels |
| `/settings/channels/:id` | `channel-detail` | Notification Channel | viewer | channels |
| `/settings/deliveries` | `deliveries` | Delivery Log | viewer | channels |
| `/settings/sso` | `sso-settings` | Single Sign-On | owner | SSO/SCIM |
| `/settings/scim` | `scim-settings` | SCIM Provisioning | admin | SSO/SCIM |

Sidebar, in this order. *Main*: CVE Search, Watchlists, Alert Rules, Saved Searches, Reports. *Settings*: Members, Groups, Channels, Delivery Log, Single Sign-On (owner only), SCIM Provisioning (admin and owner). *Admin* is unchanged. An entry whose minimum role the caller lacks is not rendered. Opening its URL still renders the page, which shows the forbidden state (section 4): the guard does not redirect, so a shared link explains itself.

SSO and SCIM are separate pages because their read roles differ: an admin may read the SCIM configuration and map groups, and gets 403 on every SSO operation.

**Area modules.** Each area owns one file under `web/src/router/areas/` that exports its routes and its sidebar entries. The router and sidebar import the five files. The foundation creates them with empty arrays, and each slice fills in only its own. So parallel slices never edit the router or the sidebar, and `dev` never shows a link to a page that is not built.

The sidebar's active test becomes "equal, or a prefix followed by `/`", and the active link gets `aria-current="page"`.

## 3. Roles

The server decides; the SPA hides or disables what the server would refuse. A composable, `useOrgRole()`, returns the caller's role in the active org and `atLeast(role)`, over owner > admin > member > viewer. It replaces the two copies of `ROLE_HIERARCHY` in `MembersView.vue` and `GroupsView.vue`.

| Area | Read | Create, change, delete | Other |
|---|---|---|---|
| Alert rules | viewer | member | validate and dry run: viewer; bind channels: member |
| Alert events | viewer | — | |
| Channels | viewer | admin | test, rotate secret, clear previous secret: admin |
| Deliveries | viewer | — | replay: admin |
| Reports | viewer | member | bind channels: member |
| Saved searches | viewer | member, and only the creator; a shared one also admin | run: viewer |
| SSO | owner | owner | link own identity: member |
| SCIM | admin | owner | list and map groups: admin |

Rules (all from the `x-min-role` values of `openapi.json` and `internal/api/server.go`):

- A control the role does not allow is not rendered. It is not shown disabled.
- A page for a role the caller lacks (for example `/alert-rules/new` for a viewer) shows the forbidden state and sends no request.
- A 403 from a mutation, after a role change in another session, shows the server's detail in the form or dialog. Nothing is retried.
- Site administrators get no extra rights on org pages; the org routes check membership only.

## 4. Page states

Every page and every independently loaded section uses one composable and one component, so the states cannot be forgotten page by page. `dev/testing-pitfalls.md` §12 lists the bugs this prevents: blank pages on failure, stale data after a parameter or org change.

`useOrgResource(load, { fallback })` calls `load(orgId)`, classifies the result, reloads when the active org changes, and drops a response that a later request has overtaken. Its `status`:

| Status | When | What the page shows |
|---|---|---|
| `loading` | first load, reload, org switch | the `<h1>`, then "Loading …" with a spinner |
| `ready` | 2xx | content, or the empty state when the list is empty |
| `notFound` | 404 | "… not found" and a link to the list. For SSO and SCIM a 404 means "not configured" and shows the set-up form |
| `suspended` | 403 `urn:cvert:error:org_suspended` | "This organization is suspended. …" and no controls. The existing banner is set by the API client |
| `upgrade` | 403 `urn:cvert:error:tier-limit` on a read | the server's detail, such as "SSO requires enterprise tier" |
| `forbidden` | any other 403, or the page's role check | "You do not have access to this page" and the role it needs |
| `error` | anything else, a rejected request included | the message with `role="alert"`, and a "Try again" button |

`PageState.vue` renders every status, and the empty state, inside one `aria-live="polite"` region, and the content of `ready` in its default slot outside that region: a form or a polled page inside a live region would be read out on every change. The `<h1>` is outside it and always rendered, because the router's title guard focuses it on the next tick after navigation.

A **background refresh** (polling, or reloading after a mutation) keeps the content on screen and does not go back to `loading`. If it fails, the content stays and a line above it says that it may be out of date.

**Org switch.** List and settings pages reload, and drop what belongs to the other org: the page cursor and a filter that holds an ID. Detail, new and edit pages go to their list, as `WatchlistDetailView` does, because the record and the watchlists in a draft belong to the other org. A form with unsaved changes is asked about before the switch, not after it, when nothing could be kept.

**Empty states** say what the thing is for and offer the create button to those who may create. A filtered list that is empty says so and offers to clear the filter instead.

**Mutation failures** never close the dialog or form. A 422 puts each message at its field through `splitFieldErrors()` (section 9); a message whose location matches no field goes in the form's summary, so none is lost. A 409 name conflict goes to the name field.

## 5. Destructive actions

`ConfirmDialog` is one component: title, consequence text, a red button with a pending label, the error shown inside the dialog, and an optional phrase to type. Every destructive action goes through it. `dev/deferred-features.md` §1.7 asks for a typed phrase on live resources only.

| Action | Typed phrase | Consequence stated |
|---|---|---|
| Delete an `active` or `activating` rule | rule name | Notifications stop. |
| Delete a rule in another status | — | |
| Disable a rule | — | CVEs that start to match while it is disabled send no notification, also after it is activated again. |
| Delete a channel | — | The signing secret is lost. A bound channel answers 409 (section 7.2) |
| Rotate a signing secret | — | The present secret keeps signing as the secondary one until it is cleared. An earlier secondary secret stops now. |
| Clear the previous secret | — | A receiver still checking the previous secret will reject deliveries. |
| Delete a report | — | |
| Delete a saved search | — | For a shared one: everyone in the organization loses it. |
| Replace SSO domains, removing one | — | Names the removed domains. |
| Delete the SSO connection | display name | Members can no longer sign in through it. |
| Rotate the SCIM token | — | The present token stops at once: provisioning fails until the identity provider has the replacement. |
| Delete the SCIM configuration | organization name | Provisioning stops. |
| Change a SCIM group's role mapping | — | Role of each member of the group is recomputed now, with the member count. |

Initial focus is on Cancel, or on the phrase input when there is one.

## 6. Secrets shown once

Three responses carry a secret that no later request returns: creating a webhook channel (`signing_secret`), rotating one, and creating a SCIM configuration or rotating its token (`token`).

`OneTimeSecretDialog` shows it: the value in a read-only input, a Copy button, the text "This is the only time it is shown", and a checkbox "I have saved it" that enables Done. Escape and a click outside do not close it. The value lives in one `ref` of the page that made the request and is cleared when the dialog closes or the page unmounts. It is never written to a store, the URL, `localStorage`, a toast or the console.

`navigator.clipboard` is undefined on plain-HTTP origins, which self-hosted installs can use. The Copy button then selects the value and says "Press Ctrl+C to copy". A failed copy never reports success.

Secrets that the server masks on read (a channel's URL path and header values, the SSO client secret) are never prefilled as if they were real; sections 7.2 and 7.5 say how each form treats them.

## 7. Pages

### 7.1 Alert rules

**List** (`list-alert-rules`): name (link), status badge, a one-line summary of the conditions, watchlist count, last updated. A status filter, kept in the URL as `?status=`. Newest first, at most 20 per page (the API's maximum), Previous and Next through `usePagination`. "New rule" for member and above.

Status is always written as text: Draft, Activating, Active, Error, Disabled.

**Detail** (`get-alert-rule`):

- The rule in words: logic, one line per condition using the vocabulary's labels, and the watchlists by name. A condition with a field or operator this build does not know is shown as its JSON.
- Activation. Creating or changing an enabled rule returns `activating` while a scan of the corpus records what already matches, without notifying. The page polls `get-alert-rule` every 5 seconds for the first minute, then every 15 (the org's request allowance, 60 a minute on the free tier, is shared by all its sessions and keys), while the tab is visible and the status is `activating`; it stops on any other status and on leaving. The text says "Scanning existing CVEs. Matches found by this scan are recorded and send no notification." The server moves a stuck activation to `error`.
- For `error`: "The activation scan failed. Activate the rule again to retry", with the Activate button. The API gives no reason (section 11, G13).
- Actions (member and above): Edit; Disable for `active` and `activating`, Activate for the other three (the API ignores `enabled: false` on a draft or failed rule); Delete. While `activating`, Edit is replaced by a note, because the API answers 409 to a change of conditions; Disable stays available.
- **Channels**, through `ChannelBindings` (section 9). With none bound it warns: "This rule notifies nobody until you add a channel."
- **Matches** (`list-alert-events` with `rule_id`, 25 per page): CVE (link), Open or Resolved, first and last fired, times fired, and "Not sent" for `suppress_delivery`. A filter for open or resolved.

**New and edit** use the rule editor (section 8). New offers "Save as draft" (`enabled: false`, 201) and "Save and activate" (`enabled: true`, 202). Both go to the detail page, where channels are added: a binding needs the rule's ID, and one screen that creates and then binds would have to explain a half-finished save. Edit sends only what changed: the API treats the presence of `logic`, `conditions` or `watchlist_ids` as a change and rescans, so a rename must not carry them. Edit has one button, "Save", and does not send `enabled`. Saving a changed query or watchlist selection of an active rule says beforehand that it will be scanned again; a rule in any other status is saved without a scan and keeps its status.

The tier limit (403 `tier-limit`) is shown in the form with the server's detail.

### 7.2 Notification channels and deliveries

**List** (`list-channels`, not paged): name (link), type (Webhook, Slack, Email), destination as the API masks it, last updated. "New channel" for admin and above.

**Create** (dialog): name, then type Webhook or Email.

- Webhook: URL; format, "Detect from the URL" (omitted from the request), JSON or Slack; custom headers as name and value rows. On success the secret dialog opens, then the detail page.
- Email: recipients, one per line, 1 to 50. No secret.
- A type the tier does not allow answers 403 `tier-limit`, shown in the form.

The format choices and their labels live in one list, `CHANNEL_FORMATS`, so that a Teams format needs one entry there and no other change to the form.

**Detail** (`get-channel`):

- Settings, and for admin and above an edit form. The type cannot change. `update-channel` replaces the whole `config`, so the form always sends all of it. Masked values are sent back as read, which the API accepts while the scheme and host are the same. The stored URL is shown as text, with a "Change URL" button that opens an empty input for the whole address: an edited copy of the masked URL would be stored as a real one. As soon as the scheme or host of the URL differs from the stored one, the form empties the header values, marks them required and says why. A masked header value is shown as "Unchanged", with a Replace button.
- **Signing** (webhook): how a receiver verifies a delivery, which PLAN.md §11.3 requires this page to document. The headers `X-CVErt-Timestamp` and `X-CVErtOps-Signature: sha256=<hex>`, the signature being HMAC-SHA-256 over `timestamp + "." + body`; `X-CVErtOps-Signature-Secondary` during a rotation; and rejecting a timestamp more than 5 minutes from the receiver's clock, in either direction. "Rotate secret" and, only while `has_secondary_secret` is true, "Clear previous secret".
- **Test** (`test-channel`): the result inline, with `role="status"`. Three outcomes: 200 `success`; 502 with `success: false` and `error`, a failed delivery whose body is a result and not a problem; and 409 when the signing secret is missing or cannot be decrypted, which says to rotate it.
- **Delete**. 409 means that active rules or reports use the channel. The channels slice makes the 409 detail name them (section 11, G8), and the dialog shows it.
- **Deliveries** of this channel, through `DeliveryLog`.

**Delivery log page** (`list-deliveries`, all channels) and the detail page share `DeliveryLog`: created, kind (Alert, Digest, Resolution), status (Pending, Sending, Delivered, Failed, Cancelled), attempts, last error, channel, and the rule or report it came from as a link. A status filter, and on the page a channel filter, both in the URL. A row expands to its payload (`get-delivery`), rendered as text. "Send again" on a failed delivery for admin and above (`replay-delivery`); a 429 says that at most 10 per hour are allowed.

### 7.3 Scheduled reports

**List** (`list-reports`, not paged): name (link), schedule ("Daily at 08:00, Europe/Berlin"), next run, status (Active, Paused). While `last_failure` is set, "Run failed" stands with the name, which stays in view when a narrow window scrolls the table. "New report" for member and above.

**Create and edit** (dialog): name; frequency, daily or weekly, with the weekday; time (`<input type="time">`, minutes); time zone, a select over `Intl.supportedValuesOf('timeZone')` plus `UTC` and the stored value if the browser lacks it, starting at the browser's zone; minimum severity, "All severities" being null on create and `""` on edit; watchlists; "Send even when there is nothing to report". Edit sends only changed fields.

The watchlist picker is that of the alert rule form (`components/watchlist/WatchlistPicker`), with texts of its own: no selection covers all CVEs, and adding an item to a watchlist does not list CVEs that did not change since the last run. A selected watchlist that was deleted stays listed as deleted until it is cleared. `watchlist_ids` is sent only when the selection changed, because the API refuses a list with a deleted watchlist in it, and an edit of another field must not fail for that. Before such a change the form reads the report again: if its watchlists were changed elsewhere, it says so once instead of replacing them. It then goes on from the report as it is by now: what the user did not edit follows it, and the next save is compared with it. When the last watchlist is cleared, the form says that digests will cover all CVEs.

The form does not offer `ai_summary`, which the API stores and which generates nothing.

**Detail** (`get-report`): the settings, next and last run in the report's time zone, Pause or Resume (`status`), Edit, Delete, and `ChannelBindings` with the same warning when empty. Two parts more:

- The report's watchlists by name, each a link, and a deleted one marked as deleted, or "Digests of this report cover all CVEs". When every one was deleted, the page says that no CVE can match, and whether digests say so or, with `send_on_empty` off, nothing is sent.
- While `last_failure` is set: its time, its cause in words, and whether the run is tried again. It is while the report is active and due, and the next run then shows as overdue. A paused report, or one with a next run ahead, is not tried again before that.

### 7.4 Saved searches

A saved search holds a DSL query, not the filters of the CVE Search page. So it is built with the same condition builder as a rule, without watchlists, which the API does not accept here.

**List** (`list-saved-searches`, up to 200, not paged): name (link), Private or Shared, "Yours" for the caller's own, last updated. A filter All, Private or Shared (`visibility`), in the URL.

**Detail** (`get-saved-search`, `execute-saved-search`): the query in words, and its results at once, in the existing `CveResultsTable` with Previous and Next, 25 per page. After each later page the search is loaded again, because another user may have changed its conditions. A 422 "saved search has invalid query" says so and offers Edit to those who may. Edit and Delete show when the caller is a member or above and `is_creator` is true, or the search is shared and the caller is an admin or above.

**New and edit**: name (at most 255 characters), "Share with everyone in the organization", and the query. The API reports an invalid `query_json` as one message without a condition, so the page checks through `validate-alert-rule` with no watchlists, as the rule editor does, and shows messages at their conditions. A stored `nl_query` is shown read-only and never sent; writing one belongs to natural-language search.

### 7.5 Single sign-on

All owner only. The page loads `get-sso`; 404 is "not configured".

**Set-up.** First the two redirect URIs to register at the identity provider, with Copy buttons: `<origin>/api/v1/auth/oidc/callback` and `<origin>/api/v1/auth/oidc/link-callback`. The SPA derives `<origin>` from `window.location.origin` and says that it must match the server's `EXTERNAL_URL`, which the server uses and the SPA cannot read. Then: display name, issuer URL (`https`), client ID, client secret, scopes (separated by spaces, default `openid profile email`; the form refuses a list without `openid`, which the API stores and sign-in then fails), enabled.

**Configured.** The same form. The client secret field is empty with the hint "Leave empty to keep the stored secret", and an empty one is not sent. If the scheme or host of the issuer changes, the secret is required again (section 11, G10). Then:

- **Email domains**, one per line, replaced as a whole by `put-sso-domains`. The SPA trims, lower-cases and de-duplicates them: a repeated domain in one request breaks the primary key and gets the API's misleading 409 "claimed by another organization".
- **Check the connection.** The API has no test operation. What there is, is linking: `GET /orgs/{org_id}/sso/link` sends the browser to the identity provider and records the caller's identity. The page offers "Link my account" in a new tab and says that success ends on a page showing `{"status":"linked"}` and that any other text is the reason it failed. Only the app renews an expired session, so a 401 there means: reload the app, then open the link again. The link is offered only while the connection is saved and enabled.
- **Links for members**, with Copy buttons: the link address above, which each member must open once while signed in, because the first SSO sign-in does not create or match an account; and the sign-in address `<origin>/api/v1/auth/oidc/<connection id>/login`. The login page has no SSO button (section 12, question 1), so without these an owner could configure SSO and nobody could use it.
- **Delete**; 409 while SCIM is configured, with a link to the SCIM page.

A wrong configuration does not lock anyone out, since password sign-in stays available. That is why a test before saving (`dev/deferred-features.md` §3.2, F-11) is not a precondition for this page.

### 7.6 SCIM provisioning

Admin reads; owner changes. The page loads `get-scim-config`; 404 is "not configured".

**Set-up** (owner): "Set up SCIM provisioning" creates the configuration, disabled and with default role viewer, and opens the token dialog. 400 means there is no SSO connection yet and links to the SSO page. An admin sees "Not configured. An owner can set it up".

**Configured**: the SCIM base URL `<origin>/api/v1/orgs/<org id>/scim/v2` with Copy; the token's prefix; for the owner, the enabled switch, default role (viewer or member), rotate token and delete; for an admin the same values as text.

**Groups** (`list-scim-groups`): name, members, mapped role, mapped group. "Edit mapping" (admin and above) opens a dialog with role (none, viewer, member, admin) and notification group (none, or one from `list-groups`). Only changed keys are sent: `mapped_role: ""` and `mapped_group_id: null` clear, and an omitted key keeps. A changed role is confirmed, since it recomputes every member's role at once.

## 8. The rule editor

Used by alert rules and saved searches. Files under `web/src/lib/alertRules/` hold the logic, without Vue; those under `web/src/components/alertRules/` hold the components.

### 8.1 Vocabulary and its source

The server's field registry (`fields` in `internal/alert/dsl/field.go`) is the only definition of fields, operators and enum values. The MCP tools already get their text from it through a generator with a drift test (`internal/alert/dsl/cmd/rulecatalog`). The SPA gets the same treatment:

- `internal/alert/dsl/cmd/uivocabulary` writes `web/src/lib/alertRules/vocabulary.gen.ts` from `dsl.ExportFieldDescriptions()`, `ecosystem.TakesSuffix` and the exported condition limit. `go generate ./internal/alert/dsl/` runs it.
- A Go test in that package fails when the committed file is not the generator's output. Adding or changing a field without regenerating fails CI.
- The file is `as const`, so `FieldName`, `Operator` and `ValueType` are literal unions. Labels are `satisfies Record<FieldName, string>` and `satisfies Record<Operator, string>`, and the function that picks a value editor ends in a `never` check. A field, operator or value type added on the server without a label or an editor fails `npm run type-check`.

So drift is a failed build in both directions. A vocabulary endpoint was rejected: it adds an API operation and a loading state, and labels and editors would still live in the SPA.

`FieldDescription.TypeDesc` is text for people. The generator maps each known text to a type code and fails on an unknown one. `affected.ecosystem` and `affected.package` share a kind; the one with enum values becomes `ecosystem`, the other `text`.

### 8.2 Coverage

| Value type | Fields | Operators | Editor |
|---|---|---|---|
| `number` | `cvss_v3_score`, `cvss_v4_score`, `epss_score` | gt, gte, lt, lte, eq, neq | number input, `step="any"` |
| `datetime` | `date_published`, `date_modified_source_max`, `kev_date_added`, `kev_due_date` | gt, gte, lt, lte, eq, neq | date and time in UTC, labelled so |
| `boolean` | `in_cisa_kev`, `kev_ransomware_use`, `exploit_available` | eq | Yes or No |
| `enum` | `severity` | eq, neq; in, not_in | select; checkboxes |
| `ecosystem` | `affected.ecosystem` | eq, neq; in, not_in | select plus an optional release for names that take one; the same with Add and a removable list |
| `string` | `cve_id` | eq, neq, regex; in, not_in | text; one per line |
| `stringList` | `cwe_ids` | contains_any, contains_all | one per line |
| `text` | `affected.package` | contains, starts_with, ends_with, eq; in | text; one per line |
| `text` | `description_primary` | contains, starts_with, ends_with, regex | text |
| `product` | `affected.cpe_product` | eq; in | text; one per line, with the hint `vendor:product` |
| `search` | `fts_query` | matches | text |

This table is documentation; the code reads the operators from the generated file. The list of editor kinds follows from the value type and from whether the operator takes a list (`in`, `not_in`, `contains_any`, `contains_all`).

### 8.3 The draft and lossless round trips

A draft is `{ logic, conditions: ConditionDraft[] }`, and a `ConditionDraft` holds a client-side key, field, operator and the *text* being edited, so that an unfinished number or date is a normal state. Two pure functions connect it to the API:

- `queryFromDraft(draft)` builds `{ logic, conditions }`.
- `draftFromQuery(query)` builds a draft, then checks that `queryFromDraft(draft)` deep-equals the input. If it does not, or a field, operator or value is outside the vocabulary, or the draft would count as unfinished (the API accepts an empty list for some fields), it returns the index of the first condition at fault and a reason, and no draft.

That check is the guarantee against silent loss: whatever the builder cannot reproduce exactly opens in the JSON view with the original text and the reason. No list of exceptions has to be kept complete. A date with an offset or fractional seconds stays in the builder: its editor falls back to a text input holding the stored string, and only editing it changes it.

An unchanged rule is never rewritten in any case, since saving sends only what differs from what was loaded.

### 8.4 Builder and JSON views

The two views are a tab pair, "Builder" and "JSON", over one state.

- **Builder.** "Match *all* or *any* of these conditions" (`and`, `or`), then a list of rows: field, operator, value, Remove. "Add condition" until the generated limit of 100. Changing the field resets the operator to the field's first one and empties the value; changing the operator keeps the value when the editor kind stays the same. The DSL is a flat list with one connective, so there is no nesting to offer.
- **JSON.** A text area with `{ "logic": …, "conditions": […] }`. Text that is not JSON shows the parser's message and blocks saving. So does an object that is not exactly `logic` (`"and"` or `"or"`) and `conditions` (an array): another key, such as a pasted `watchlist_ids`, is named in the message and not dropped. Going back to Builder runs `draftFromQuery`; on failure the editor stays in JSON and says which condition the builder cannot show. JSON is a full editor, not a preview: whatever the API accepts can be saved from it.
- **Watchlists** are outside both views: checkboxes over the org's watchlists, all pages loaded (the API returns 20 at a time). "Only CVEs that match an item of these watchlists. Applies in addition to the conditions, also with *any*." An ID on the rule that is no longer in the list is shown as "Deleted watchlist" and stays checked until removed; the API refuses to save a changed selection that contains it.

### 8.5 Validation

- Locally the editor checks only completeness: each condition has a value of the right shape. An incomplete draft is not sent and shows no error before the first save attempt.
- 500 ms after the last change, a complete draft goes to `validate-alert-rule`. A newer request aborts an older one, and a late answer is dropped. Messages with `index >= 0` show under that condition; `index` −1 shows above the list. Rules such as "a regex needs a condition that narrows it" therefore live only on the server.
- Errors block Save and warnings do not. A blocked Save button stays enabled: pressing it sends nothing, shows the messages, those of incomplete conditions included, and moves focus to the first. A warning starts with the word "Warning".
- If validation itself fails (network, 429), the editor says that the rule could not be checked and leaves Save enabled: the save is validated too.
- Saving maps the 422 locations `body.conditions[i]…` to the same places.
- Moving or removing a row moves or removes its messages, because they are keyed by the draft's client-side key and not by index.

### 8.6 Dry run

A "Preview" panel beside the editor, below it on narrow screens. Look-back of 7, 30 or 90 days, or another number from 1 to 365 (default 30). It runs on a button, `dry-run-unsaved-alert-rule` for a draft, and marks its result "The rule has changed since this preview" after a change.

`dev/deferred-features.md` §1.4 sketched a preview that runs by itself. It is a button here because the server runs at most 2 dry runs at once *for all orgs* and each may take 10 seconds; an automatic one per editing pause would mostly show "busy".

What it shows, following §1.4's wording rules:

- "**N** CVEs published in the last D days match this rule." Never "would have sent N alerts".
- Counts by severity, how many are in CISA KEV, a table of counts per week, and up to 10 sample CVEs as links. A table, not a chart: at most 54 numbers, and no chart library.
- `lookback.partial`: "This rule is too broad to estimate", never a zero. The top-level `partial`, `match_count` and `sample_cves` describe a separate query over the whole corpus and are not shown: with `partial` true and `lookback.partial` false the look-back count is exact.
- 503 `dry_run_busy`: retried once after `Retry-After`, then "Estimate unavailable, try again". 503 `dry_run_time_limit` and 429: "Estimate unavailable" with the reason. None of them is shown as an error in the rule.
- 422: messages at their conditions.

## 9. Shared pieces, built first

Each is used by at least two slices or by the shell. Anything used by one slice stays in that slice.

| Piece | Used by | Why shared |
|---|---|---|
| `router/areas/*.ts`, data-driven sidebar | all | disjoint files (section 2) |
| `useOrgRole` | all, Members, Groups | one role order |
| `useOrgResource`, `PageState` | all | section 4 |
| `ConfirmDialog` | all | section 5 |
| `OneTimeSecretDialog` | channels, SCIM | section 6 |
| `CopyField`: labelled read-only value with Copy | secret dialog, SSO, SCIM | the clipboard fallback in one place |
| `ChannelBindings` | rules, reports | same operations under two paths; each change is a `PUT` or `DELETE` at once, with its error at the row |
| `PagerButtons` | rules, events, deliveries, saved search results, CVE Search | the markup exists once in `CveSearchView` and would be copied four times |
| `splitFieldErrors`, problem constants | all | one reading of 422 `errors[]` |
| `formatRelativeTime`, `formatDateTime` in `lib/dates.ts` | all | the first is private to `WatchlistListView` |
| `NativeSelect`, `Textarea` in `components/ui` | all forms | below |
| fixture builders in `__tests__/fixtures.ts` | all specs | one file that slices would otherwise all edit |
| `vocabulary.gen.ts` and its generator | rules, saved searches | needs Go and web together |

**Native form controls.** Selects, checkboxes and radio buttons on these pages are native elements with the project's styling, as `CveSearchFilters` has. A rule can have 100 conditions with two or three selects each; native selects keep that light, work with every screen reader and phone, and can be driven in jsdom, where the reka-ui select cannot without exposing component internals (`defineExpose` in `MembersView`, for tests only). Existing pages keep theirs.

The condition builder is the largest single piece and only two slices need it. The rules slice builds it first, as its own pull request; the other slices do not wait for it, and the saved-search slice builds its list, results and delete before it needs it.

## 10. Accessibility, keyboard and tests

`dev/specs/accessibility-spec.md` applies in full (WCAG 2.1 AA). What these pages add:

- One `<h1>`, rendered in every state. Section headings are `<h2>`; `EmptyState` changes from `h3` to `h2` so no level is skipped.
- Each condition row is a `<fieldset>` with the legend "Condition 3" (visually hidden), and its selects have their own labels. Adding a row focuses its field select. Removing one focuses the next row's Remove button, or "Add condition" if none is left. Both are announced ("Condition 3 removed") in a polite live region.
- Messages from debounced validation are in a polite region: a `role="alert"` would interrupt typing. Messages after a failed save are `role="alert"`, and focus goes to the first field with an error.
- Tabs follow the reka-ui pattern: arrow keys move, and the panel is labelled by its tab. When a switch to Builder is refused, focus stays on the tab list and the reason is announced.
- Status is text and not colour alone. Icon-only buttons have labels that name their row ("Delete channel Ops Slack").
- Polling updates only the status text, in a `role="status"` element, and never moves focus.
- At 200 % zoom and at 375 px, condition rows stack and tables scroll inside their own container.

**Tests per page** (Vitest, with the API client mocked at the client boundary, as existing specs do). Each page has at least: loading, content, empty, error with retry, forbidden, suspended; the write controls absent for each lower role; org switch; each mutation's success, 422, 409 where it exists, and network failure; the exact request body. In addition: every (field, operator) pair of the generated vocabulary survives draft → rule → draft; one fixture per reason a rule cannot be shown; the secret absent from the DOM and storage after the dialog closes; polling started and stopped, with fake timers.

Go changes are tested through the real router against Postgres (`internal/api`, `testutil`).

Each slice also takes screenshots of its pages in a real browser (the plan gives the script). jsdom sees neither layout nor focus rings.

## 11. API gaps and defects

Found while mapping the pages to the operations. "Foundation" and "channels" say which pull request fixes it.

| # | What | Where | Effect on the pages | Handling |
|---|---|---|---|---|
| G1 | A saved search does not say who made it | `savedSearchEntry`, `internal/api/saved_searches.go:39` | Cannot tell whose Edit and Delete the server allows | Foundation: `is_creator` (boolean, for the caller) |
| G2 | A channel does not say that a previous secret is still active | `ChannelEntry`, `internal/api/channels.go` | Cannot tell when "Clear previous secret" applies | Foundation: `has_secondary_secret` |
| G3 | Renaming an alert rule, channel or report to a name in use answers 500. Create answers 409. The three patch handlers do not check for the unique index | `alert_rules.go:625`, and the patch handlers in `channels.go`, `reports.go` | A normal mistake reads as a server fault | Foundation: 409 |
| G4 | Creating or renaming a saved search to a name in use by the same person answers 500 (`saved_searches_name_uq`) | `saved_searches.go` | As G3 | Foundation: 409 |
| G5 | Create and patch of an alert rule list warnings among the 422 `errors[]`, and lose the index of an error that names no field. Dry run does neither (`dslErrorDetails`) | `alert_rules.go:561` and the create handler | A warning would be shown as the reason a save failed, or at no condition | Foundation: use `dslErrorDetails` |
| G6 | `test-channel` answers 502 with `TestChannelResult`; the spec declares only 200 and the problem default | `openapi_spec.go:1270` | The generated type of the error is wrong | Foundation: declare 502 |
| G7 | A digest delivery has `rule_id` `00000000-0000-0000-0000-000000000000` | `internal/api/deliveries.go` | A link to a rule that does not exist | Foundation: omit `rule_id` when there is none |
| G8 | Deleting a channel in use answers 409 without saying what uses it, and no operation lists it | `deleteChannelHandler` | The user has to open every rule and report | Channels: name up to 5 of the rules and reports in the detail |
| G9 | `patch-sso` accepts `client_secret: ""` and stores it | `internal/api/sso.go` | A form that sends an empty field breaks sign-in | Foundation: 422. The form does not send it either |
| G10 | `patch-sso` accepts a new `issuer_url` and keeps the stored client secret, so the next sign-in sends that secret to the new issuer's token endpoint. An owner who never knew the secret can obtain it this way. Channels already refuse this: "a stored secret stays with its scheme and host" (`resolveMaskedChannelConfig`, `channels.go:677`) | `sso.go:377` | The form asks for the secret again when the issuer's scheme or host changes | Foundation: 422 at `body.client_secret` in that case |
| G11 | `bind-rule-channel` does not check that the rule exists: an unknown ID breaks a foreign key and answers 500, and another org's rule ID inserts a row that nothing reads. The report operation checks both | `alert_rules.go:1244` | 500 after a rule is deleted in another tab | Foundation: 404 |
| G12 | Response fields with fixed values are plain strings: channel `type`; delivery `kind` and `status`; report `status` and `severity_threshold`; SCIM `default_role` and `mapped_role`. The `status` filter of deliveries is too | response structs, `openapi_spec.go` | Types cannot catch a wrong status name (this has happened, see below) | Foundation: `enum` tags |
| G13 | An alert rule in `error` gives no reason | `AlertRuleEntry` | The page can only say "retry" | Not fixed. Needs a stored reason |
| G14 | No operation tests an SSO connection | `sso.go` | Section 7.5 uses linking | Not fixed. Section 12, question 2 |
| G15 | The SPA cannot read `EXTERNAL_URL` | — | Redirect URIs and the SCIM base URL come from the browser's origin | Not fixed: they are the same origin in every supported deployment, and the page says what must match |
| G16 | Reports store `watchlist_ids` (without checking that the org owns them) and `ai_summary`, and the digest uses neither | `reports.go`, `internal/notify/digest.go` | Section 7.3 leaves `ai_summary` out | Digests use `watchlist_ids`, and the API checks them (PLAN.md §12.1). Nothing uses `ai_summary` |
| G17 | The link callback ends on raw JSON, and its errors on plain text | `oauth_oidc.go`, `oidcLinkCallbackHandler` | Opened in a new tab, with an explanation | Not fixed. Belongs with question 1 |
| G18 | A name of more than 255 characters for an alert rule, channel or report breaks a check constraint and answers 500. Saved searches check it, but count bytes | the create and patch handlers | As G3 | Foundation: 422 at `body.name`, counting characters as the constraint does. The name inputs stop at 255 too |

Seen on the way, outside these pages and not changed by the plan:

- The site-admin deliveries page and API filter on `claimed` and `delivered`, which the table's check constraint does not allow (`internal/api/admin_deliveries.go:52`, `web/src/views/admin/AdminDeliveriesView.vue:46`; the values are `processing` and `succeeded`). Those filters always return nothing.
- `WatchlistListView.vue` shows Create and Delete to viewers, whom the API refuses, and loads only the first 20 watchlists.
- `RecoveryCodesDisplay.vue` and `MfaEnrollment.vue` call `navigator.clipboard` unguarded, which throws over plain HTTP.
- `web/src/stores/counter.ts` is scaffold code that nothing uses.

## 12. Decisions for Sam to review

**No question blocks the work.** Two product questions are worth an answer, and the pages do not wait for it:

1. **SSO sign-in on the login page.** The API has `POST /auth/discover` and the login route, but the login page uses neither, so members need the sign-in address from section 7.5. Recommendation: build it as a follow-up slice, together with a readable end page for linking (G17). It is small, but it changes the sign-in flow and deserves its own review.
2. **An SSO connection test** (`dev/deferred-features.md` §3.2). Recommendation: not now. Linking tests the real path, and a wrong configuration locks nobody out while password sign-in stays available. Build it before any "SSO only" enforcement.

Choices made here. Say so if you want one changed:

| Choice | Instead of |
|---|---|
| Channels, Delivery Log, SSO and SCIM under Settings; rules, saved searches and reports under Main | one "Alerting" group |
| Channels are bound on the detail page, after creating the rule or report | picking them in the create form |
| Dry run on a button | running by itself after each pause (§1.4 sketch) |
| Typed phrase only for deleting a live rule, the SSO connection and the SCIM configuration | on every delete |
| Forbidden pages explain themselves; navigation hides their entries | a redirect |
| Native selects and checkboxes on these pages | reka-ui selects |
| AI summary left out of reports until the digest uses it | offering a stored setting that does nothing |
| One question, "Discard your changes?", before a form with unsaved changes is left: rules, saved searches, channels, reports, the SSO connection and its domains (`useUnsavedChanges`). It is asked on a link, Back, Cancel, closing a dialog and choosing another organization; closing or reloading the tab gets the browser's own question. Signing out and the end of a session are never held up | no warning. Losing a long query to a stray click costs more than one question |
| Dates in rules edited in UTC | local time, converted |
| The same question in the other forms: SCIM settings and mappings, watchlists and their items, groups, invitations and a new organization. A form that creates a watchlist, item, group, invitation or organization has changes once text was typed into it, a form for a stored record when anything differs from it | asking about a chosen role or ecosystem alone, which is one click to choose again |
| A request that gets no answer says that it may have worked and what to do. The list on the page, or the watchlist whose name was edited, is loaded again. The text follows what a repeat does: the server refuses a second watchlist, group, invitation or watchlist item, and a repeated edit does no harm, so SCIM settings and mappings keep the general text. It would make a second organization, so that page looks for the organization itself, opens it when it is there, and looks again before another try | "Please try again", which for an organization makes a second one |
| A 404 on a delete means that the record is gone, so its row goes away | "Failed to delete" after an earlier try whose answer was lost |
| A generated vocabulary file with a drift test | a vocabulary endpoint |
| The API asks for the SSO client secret again when the issuer moves to another host (G10), as it does for channels | keeping the stored secret |
