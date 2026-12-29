# CVErt Ops API guide for AI agents

This guide is for an AI agent that calls the CVErt Ops REST API directly with an API key, and for the person who configures that agent. It says what each key can call, how to read the answers, and how to recover from each error.

The server publishes this guide at `GET /api/v1/agents.md`. That route is public: it needs no credential, and it ignores any credential that is sent.

The OpenAPI 3.1 document at `GET /api/v1/openapi.json` gives every request and response shape. This guide does not repeat those shapes. It gives examples only where a shape is easy to get wrong. All paths below are relative to `/api/v1`.

## 1. Keys and identity

Send the API key in the `Authorization` header:

```
Authorization: Bearer cvo_...
```

The server never accepts a key in the URL. A request with a non-empty query parameter named `api_key`, `apikey`, `api-key`, `token`, `access_token`, `key`, `secret` or `bearer` (in any case) is refused with 400.

An API key belongs to one org. It acts as the user who created it, and it cannot reach any other org.

Call `GET /whoami` first. For an API key, the answer has these members:

- `org.id`: the org ID. Use it in every `/orgs/{org_id}/...` path.
- `org.role`: the key's effective role in the org. Use this value, not `api_key.role`, to decide what the key may do.
- `api_key.role`: the highest role the key may act with.
- `api_key.scope`: `full` or `watch` (see section 2).
- `org.rate_limit`: the org's request bucket, as `requests_per_minute` and `burst` (see section 7).
- `server.version`: the server's build version, or `dev`. Use it for diagnostics only. Do not use it to decide whether an operation exists.

The effective role is the lower of two roles: the key's role, and the creator's current role in the org. The server computes it on every request to a route under `/orgs/{org_id}/`, and `whoami` reports it. So the effective role changes when an admin changes the creator's role. The `/cves` routes authenticate the key but compute no org role: any key the server accepts can read them.

A key of an org that a site admin has suspended gets 403 with problem type `urn:cvert:error:org_suspended` on every route that authenticates the key, `whoami` and the `/cves` routes included. The server checks suspension before it checks the key's scope. Stop and tell the operator; retrying does not help. A public route, such as this guide's, authenticates no key: it answers whatever key is sent, a suspended org's key included.

Other answers from `whoami`:

- 401: the key is unknown, revoked or expired, or its creator's account is disabled.
- 403 with no problem type: the creator is no longer an active member of the key's org. Every org route refuses such a key. The `/cves` routes do not check membership, so they still answer it.

## 2. What a key can do

Two things decide whether a key may call an operation:

1. The key's scope. Each operation in the OpenAPI document has the extension `x-api-key-scopes`. It lists the key scopes that may call the operation. An empty list means the operation accepts no API key: it is public, only a browser session can call it, or it has its own credential.
2. The key's effective role. The extension `x-min-role` gives the lowest effective role the operation accepts. An operation with no `x-min-role` and with `security` accepts any caller that security accepts.

An operation with `x-own-credential: true` (such as `POST /auth/refresh`) handles its credentials in a way of its own: the cookies it reads are documented as its own cookie parameters, and what it does without one differs by operation (for example, `POST /auth/logout` succeeds without a refresh cookie). Read the operation's cookie parameters and description. It has no `x-min-role` and no key scope, and an API key does not stand in for the cookies it reads.

On a route that authenticates the key, a key outside its scope gets 403 with problem type `urn:cvert:error:key_scope`, and a key whose effective role is too low gets 403 with no problem type. A public route checks neither.

A watch-scoped key is always created with the role `member`. Its effective role is the lower of `member` and its creator's current org role. If the creator becomes an admin or an owner, the key stays at `member`. If the creator becomes a viewer, the key's effective role becomes `viewer`, and its watchlist writes are refused with 403.

The table covers the operations an agent uses. "Yes" means the server accepts the call from that key. Each key acts in its own org only.

| Operation | Full-scope viewer key | Full-scope member key | Watch-scope key |
|---|---|---|---|
| `GET /whoami` | Yes | Yes | Yes |
| `GET /cves`, `GET /cves/{cve_id}`, `GET /cves/{cve_id}/sources`, `GET /cves/{cve_id}/fix-status` | Yes | Yes | Yes |
| `POST /orgs/{org_id}/check` | Yes | Yes | Yes |
| `GET /orgs/{org_id}/alert-events` | Yes | Yes | Yes |
| `GET /orgs/{org_id}/alert-rules` | Yes | Yes | No (`key_scope`) |
| `POST /orgs/{org_id}/alert-rules/validate` | Yes | Yes | No (`key_scope`) |
| `POST /orgs/{org_id}/alert-rules/dry-run`, `POST /orgs/{org_id}/alert-rules/{id}/dry-run` | Yes | Yes | No (`key_scope`) |
| `GET /orgs/{org_id}/watchlists`, `GET /orgs/{org_id}/watchlists/{id}`, `GET /orgs/{org_id}/watchlists/{id}/items` | Yes | Yes | Yes |
| `POST /orgs/{org_id}/watchlists/{id}/items`, `PUT /orgs/{org_id}/watchlists/{id}/items`, `PUT /orgs/{org_id}/watchlists/{id}/cve-items`, `DELETE /orgs/{org_id}/watchlists/{id}/items/{item_id}` | No (403, role) | Yes, while the creator's role is member or higher | Yes, while the creator's role is member or higher |
| `GET /agents.md`, `GET /openapi.json` | Public | Public | Public |

A full-scope member key is also limited by its creator's role in the same way: its effective role falls to `viewer` when the creator becomes a viewer.

"Read-only" describes a full-scope viewer key for the operations in this table: none of them changes data for that key. The alert-rule validate and dry-run operations and the check are `POST` requests, but they store nothing. A full-scope viewer key can still call routes outside this table that change state:

- `DELETE /orgs/{org_id}/api-keys/{id}` revokes an API key that the key's creator made, the calling key included.
- `POST /orgs` creates a new org, owned by the key's creator. The key cannot reach the new org.

It can also call the AI routes (`POST /orgs/{org_id}/ai/nl-search` and `POST /orgs/{org_id}/ai/summarize/{cve_id}`), which spend the org's daily AI quota. A watch-scoped key can call none of these routes.

## 3. Checking components

`POST /orgs/{org_id}/check` answers, for each listed component version, which advisories affect it.

### Item forms

Each item has exactly one of three forms. The optional `id` is echoed in the result, unless it is empty, longer than 128 characters, or holds a control character: the result's `id` is then null. (Invalid UTF-8 anywhere in the body refuses the whole request with 400.) Correlate results with items by `index`, the item's position in the request; results come in request order.

A purl, with the version inside the purl. Send no other component field with it:

```json
{"items": [{"id": "web-1", "purl": "pkg:npm/lodash@4.17.20"}]}
```

An OSV ecosystem name, a package name and a version:

```json
{"items": [{"id": "api-1", "ecosystem": "PyPI", "name": "requests", "version": "2.19.0"}]}
```

A CPE 2.3 formatted string with a version. Omit `version` when the CPE's own version component holds it:

```json
{"items": [
  {"id": "proxy-1", "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "version": "2.4.49"},
  {"id": "proxy-2", "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}
]}
```

### A bad item

A bad item gets one of three answers:

- A body that is not valid JSON, or a member of the wrong JSON type, refuses the whole request with 400.
- An unknown member, in the body or in an item, refuses the whole request with 422. The problem's `errors[].location` names the member.
- An item that decodes but is not a valid component is answered in the 200. That item's `status` is `invalid`, and its `error.code` says why (for example `invalid_form`, `version_required`, `value_too_long`). The other items are answered normally.

An empty `items` list, or one with more than 500 items, refuses the whole request with 422.

### Verdicts

Each result has a `status`:

| `status` | Meaning | What an agent may conclude |
|---|---|---|
| `affected` | At least one advisory reports this version affected. | The version is affected. Read `advisories` for each fix (`fixed_version`, `fix_major`, `fix_ecosystem`). |
| `not_affected` | Every advisory found for the item was decided, and none reports this version affected. | The version is not in any analysed or CNA-named advisory held. That is the whole coverage of the clearance: it says nothing about an advisory the corpus does not hold. This is the only status that clears a version. It is given only when the item's `data_complete` is true. |
| `unresolved` | No advisory was established as affected, and either one or more advisories could not be decided for this version, or the item's `reason` is `distro_lists_fixes_only`. | Nothing. The version is not cleared. Read each listed advisory's `reason` and `counts.cannot_evaluate_by_reason`, or the item's `reason`. |
| `cannot_evaluate` | The check could not be completed for this item. | Nothing. The version is not cleared. Read `reason`, or the listed advisories when `reason` is null. |
| `no_advisory_found` | No matching advisory was found in the searched data. | Only that no advisory matched. This is not a statement that the component is safe. It is given only when the item's `data_complete` is true. |
| `invalid` | The item could not be read. | Nothing about the component. Fix the item; `error` says what is wrong. |

The item reason `distro_lists_fixes_only` comes with `unresolved` even when every advisory found was evaluated and none reports the version affected. The item is a package of a distribution whose feed records issued fixes only (Red Hat, AlmaLinux, Rocky Linux, Alpine, SUSE, openSUSE, Azure Linux, Mageia, TuxCare, openEuler, Red Hat Lightwell, and any distribution not known to record unfixed vulnerabilities). A vulnerability that such a distribution has not fixed has no record, so the check never clears an item of it. The answer still shows that no published fix is missing for the version, and a version inside an affected range still answers `affected`.

An advisory with `verdict` `cannot_evaluate` and `reason` `version_not_assessed` leaves the version undecided. Its text warns that other versions went unchecked or may be affected. The package version lies below or between affected ranges, and no range bound names its release line. For a warning confined to unsupported versions, ranges must also start on at least two lines. If this is the only reason the item cannot be cleared, its status is `unresolved`. The check excludes unassessed versions from `fixed_version`.

Use the language package when you have its identity. For example, a check of `pkg:pypi/django@3.2.25` can report `version_not_assessed` where a CPE check of Django 3.2.25 reports `not_affected`. CPE and distribution checks do not use this rule. The check does not look up support dates. Even with complete feeds, a missing warning or an inaccurate range can leave a vulnerable version outside all reported ranges.

Other members that qualify the answer:

- `priority` ranks the item's affected advisories by exploitation: `kev_ransomware`, `kev`, `epss_high`, `other`, highest first. It is null when no advisory reports the version affected. It says nothing about whether the version is affected.
- `data_complete`, on each item, is true when every feed the item depends on has finished a full walk and succeeded within 7 days. An `invalid` item always has `data_complete` false. The top-level `data_complete` combines the valid items only: a request whose items are all invalid has a top-level `data_complete` of true while each result has false. When an item's `data_complete` is false for a valid item, a feed that item depends on is incomplete, and the item's status is never `not_affected`, `unresolved` or `no_advisory_found`.
- `exploit_data.stale` is true when the CISA KEV or EPSS data behind `priority` is old, or when its age is not known (a feed that never succeeded, or an EPSS model run date that is not recorded). It qualifies `priority` only. It does not change `data_complete` or the feeds.
- `advisories_truncated` is true when more advisories applied than are listed. `status`, `priority` and `counts` use all of them. An advisory that is absent from `advisories` can still affect the version.
- `matched_ranges_total` on an advisory counts every range that contains the version. It can be larger than the number `matched_ranges` lists. The verdict and the fix use every range.

### Asking about one advisory

To ask "is this component version affected by CVE-2026-109618", send the advisory or CVE ID as `target_id`. It applies to every item of the request:

```json
{"target_id": "CVE-2026-109618",
 "items": [{"id": "php", "ecosystem": "Ubuntu:26.04:LTS", "name": "php8.5", "version": "8.5.4-0ubuntu1.4"}]}
```

Every result then has a `target` member, invalid items included. Without `target_id` (or with `target_id` null), no result has the member. The result above, cut to the members this section is about:

```json
{"index": 0, "id": "php", "status": "affected", "data_complete": true,
 "counts": {"affected": 3, "cannot_evaluate": 0, "not_affected": 0, "retracted": 0, "cannot_evaluate_by_reason": {}},
 "target": {"id": "CVE-2026-109618", "evaluated": true, "records": [
   {"advisory_id": "UBUNTU-CVE-2026-109618", "cve_ids": ["CVE-2026-109618"], "disposition": "affected", "reason": null,
    "fixed_version": "8.5.4-0ubuntu1.5", "fix_major": "same", "fix_ecosystem": "Ubuntu:26.04:LTS", "priority": "other"}]}}
```

`target_id` is an opaque, case-sensitive ID of 1 to 256 characters with no whitespace, no control character and no `/`; any other string is refused with 422 at `body.target_id`. The server matches it exactly against the stored advisory IDs of the item's candidate records: a record matches when its `advisory_id` is the target, or when its ID names the target as its CVE (a CVE record, or a per-CVE distribution tracker record such as `UBUNTU-CVE-2026-109618`). It does not resolve a feed's own ID or alias for an advisory that is stored under another ID. An ID the corpus does not hold is answered like any other.

Each record has a `disposition`, the outcome for that one record. Tell these six readings apart:

| What the block holds | What an agent may conclude |
|---|---|
| A record with `disposition` `affected` | This record reports the version affected. The item's `status` is then `affected`. The record carries the same fix and `priority` as the record's entry in `advisories`, also when the listing was cut before it. |
| A record with `disposition` `not_affected` | This record does not report the version affected. That does not clear the version: only the item's `status` `not_affected` does. The item's status still accounts for other records, incomplete feeds and distributions whose feeds list issued fixes only. |
| A record with `disposition` `cannot_evaluate` | This record could not be evaluated for the version; `reason` says why. Nothing about the version follows from it. |
| A record with `disposition` `retracted` | The stored advisory record is rejected or withdrawn. It is counted as retracted and skipped when the version is evaluated. Its presence can still establish that a distribution package exists, which decides between `distro_package_not_found` and `no_advisory_found`. |
| `evaluated` true, `records` empty | No record that matches the target is among this item's candidate records. That does not say whether the advisory exists, and it does not say the component is safe. |
| `evaluated` false, `records` empty | The item's candidates were not all read: the item is `invalid`, or it is `cannot_evaluate` with reason `too_many_candidates`. The block says nothing. |

`evaluated` true says the item's candidate records were all read and grouped. It says nothing about feed completeness: an item with `data_complete` false can have `evaluated` true. A target matches at most one record under its own ID and one per-CVE tracker record per distribution prefix, so `records` holds at most 5 entries, and every match is listed. Each record is also counted once in the item's `counts` under its disposition.

### Check limits

- At most 500 items per request, within the 1 MiB request body limit.
- One request reads at most 200,000 candidate rows and 134,217,728 bytes (128 MiB) of row data. A request over either limit is refused with 422 and problem type `urn:cvert:error:candidate_limit_exceeded`. Split the items over several requests.
- One item reads at most 50,000 candidate rows. An item over that limit is answered with status `cannot_evaluate` and reason `too_many_candidates`.
- An advisory with more than 1,000 ranges for one item is not evaluated: it gets verdict `cannot_evaluate` and reason `too_many_ranges`, which `counts` and the item's status include. It is listed only within the listing limit, so 100 higher-ranked advisories can leave it out of `advisories`. The item is still `affected` when another advisory affects the version. Otherwise the item is `cannot_evaluate`: with reason `too_many_ranges`, unless a failure about the item's version comes first. Such a failure gives the item its own reason (such as `invalid_version` or `unknown_version_scheme`), or, when an advisory carries it, leaves the item's `reason` null and sets it on that advisory.
- At most 100 advisories are listed per item, and at most 20 matched ranges per advisory.
- A package `name` can have at most 512 characters.

### Check failures

- 503 with problem type `urn:cvert:error:check_busy` and a `Retry-After` header: every check slot of the server is in use (one check runs at a time on a server). The server read and parsed the body, but read no candidate rows. Wait the `Retry-After` seconds and send the same request.
- 503 with problem type `urn:cvert:error:check_time_limit` and no `Retry-After`: the check did not finish within its time limit (at most 30 seconds), or the request was cancelled, and nothing was answered. Split the items over several requests. Do not send the same request again unchanged: it can run past the limit again.
- 422 with problem type `urn:cvert:error:candidate_limit_exceeded`: split the items over several requests.

A request of one item that still gets `check_time_limit` or `candidate_limit_exceeded` leaves that item unanswered in this run. Stop sending that item, and report it to the operator with the request ID. A `check_time_limit` can come from a temporary database delay or a cancelled request, so a later run can answer the item.

A failed check answers nothing partial.

## 4. Searching advisories

`GET /cves` searches the global CVE corpus.

Filters:

- `severity` takes a comma-separated list, such as `severity=critical,high`. Send it once: when the parameter is repeated (`severity=critical&severity=high`), only the first value is read. Each value is compared, without regard to case, with the severity stored for the CVE. The documented values are `critical`, `high`, `medium`, `low` and `none`. The values are not checked against a list, so a value that no CVE holds matches nothing. `unknown` matches only a CVE whose stored severity is the text `unknown`. A CVE with no severity matches no value.
- `cvss_min` and `cvss_max` (0 to 10) compare the CVE's CVSS v4 score where it has one, and its CVSS v3 score otherwise. A CVE with neither score does not match.
- The stored severity can come from the CVSS v3 rating even when the CVE has a v4 score: the NVD and MITRE adapters take the v3 rating first. So a severity filter and a score filter can disagree for one CVE.
- `epss_min` and `epss_max` take a probability from 0 to 1 (0.05 means 5 percent). A CVE with no EPSS score does not match.
- `date_from` and `date_to` filter on `date_modified`, which moves on a material change: severity, scores, CWEs, KEV or exploit state, affected products, or a rejection or its reversal. A change to only the description, the source's status wording, the references or the EPSS score does not move it. Each accepts two forms: a date (`2026-12-01`), or an RFC 3339 timestamp with a UTC offset (`2026-12-01T12:00:00Z`). A `date_to` date covers that whole UTC day. An empty value (`date_from=`) means no filter. Any other form is refused with 422 at `query.date_from` or `query.date_to`.
- `q` can have at most 1,000 characters; a longer one is refused with 422 at `query.q`.
- `package_name` needs `ecosystem`. `package_name` without `ecosystem` is refused with 422.

A filter value that does not parse is refused with 422 at its location.

Pagination: `limit` is the page size, from 1 to 100, default 25. The response has `next_cursor` only when another page follows. Pass it as `cursor` for the next page, with the same filters. When `next_cursor` is absent, the page is the last one. A cursor the server cannot decode is refused with 400 and problem type `urn:cvert:error:invalid_cursor`: search again from the first page.

## 5. Polling alert events

`GET /orgs/{org_id}/alert-events?order=asc` is a feed. It gives each event's current state; it is not a history of changes. Each event has one entry. Each change to the event (its first fire, a reopen, a resolve, or a move to a new CVE ID) moves that entry to a new position in the feed.

To poll:

1. Send the first poll without `after`.
2. Upsert each entry into your copy by its `id`.
3. Commit the effects of the page. Then store its `next_cursor`. Store the cursor only after the commit, so that a crash does not skip a page.
4. Send the next poll with `after` set to the stored cursor. Keep every filter the same as in the poll that produced the cursor.
5. A page shorter than `limit` means the poller has caught up. Keep the cursor for the next run.

Rules:

- A first poll that matches nothing (no events yet, or none that match the filters) returns no `next_cursor`. Send the next poll without `after` again. Every poll that sends a non-empty `after` gets a `next_cursor` back; an empty `after` counts as none.
- An event that is resolved and reopened between two polls arrives once, in its current state. `last_match_state` true means open; `times_fired` counts its fires.
- Filters apply to each event's current state. A poller that filters on `last_match_state=true` does not see resolves. To see resolves, do not filter on state.
- `since` compares `last_fired_at`, which a resolve does not change. So `since` can hide a recent resolve of an event that last fired before it.
- When a CVE is renamed, its events move to the new CVE ID, each at a new feed position. An event that would collide with an existing event of the same rule and material hash under the new ID is not moved, and stays under the old CVE ID. If it is open, it is closed (`last_match_state` false) at a new feed position. If it is already resolved, it keeps its existing feed position, so no feed entry reports the rename for it.
- Retention deletes an event once it has been resolved for longer than the org's alert-event retention period, and an open event only if it last fired longer ago than that and can no longer resolve: its rule was deleted or switched off that long ago, its CVE ID no longer exists, or a later open event of the same rule and CVE took its place. A deletion has no feed entry. A poller that keeps open events must reconcile from time to time: read the events again without `after`, and match them by `id`.
- Resuming from an older cursor after a crash can return some events again. The upsert by `id` absorbs them.
- `limit` is from 1 to 1000, default 100. With `expand=rule`, `limit` is at most 100.
- An `after` value the server cannot decode is refused with 400 and problem type `urn:cvert:error:invalid_cursor`. The stored position is unusable: start again without `after`, and reconcile by `id`.

## 6. Keeping a watchlist in step with a scanner

Four operations change items:

- `PUT /orgs/{org_id}/watchlists/{id}/cve-items` with `{"cve_ids": [...]}` makes the watchlist's CVE items exactly the listed IDs. It leaves package and CPE items untouched. It replaces every CVE item on the watchlist, including ones added by hand or by another writer. Use it to mirror a scanner's CVE output.
- `PUT /orgs/{org_id}/watchlists/{id}/items` with `{"items": [...]}` makes the watchlist hold exactly the listed items, of every type. It removes every item, of any type, that the list does not name.
- `POST /orgs/{org_id}/watchlists/{id}/items` adds one item.
- `DELETE /orgs/{org_id}/watchlists/{id}/items/{item_id}` removes one item.

Both replace operations run in one transaction and return the counts `added`, `removed` and `unchanged`. Repeating a request changes nothing. One invalid item refuses the whole request, and nothing is changed.

An empty list is valid, and it clears: `{"cve_ids": []}` removes every CVE item, and `{"items": []}` removes every item. Never send an empty list because a scan produced no output. Send one only when the scan ran and really found nothing. A missing or null `cve_ids` or `items` is refused with 422.

A single add of an item that is already on the watchlist answers 409 with problem type `urn:cvert:error:watchlist_item_exists`. Only that type means "already present"; treat it as success. A 409 with no type means something else:

- On a single add, the package is already on the watchlist with a different namespace (the stored item is not the one you sent, though it matches the same advisories), or the conflicting item was removed while the add ran (send the request again).
- On the whole-list replace, the list names the same package and version more than once with different namespaces.

Fields by item type:

| `item_type` | Required fields | Optional | Limits |
|---|---|---|---|
| `package` | `ecosystem` (an OSV ecosystem name) and `package_name`, or `purl` alone | `namespace` (stored, not used for matching; the empty string means none); `version` | `version` 1 to 256 characters, `purl` at most 1,024; `package_name` 1 to 255 characters, not blank; `namespace` at most 255 characters, and a non-empty `namespace` of only whitespace is refused |
| `cpe` | `cpe_normalized` | none | starts with `cpe:2.3:`, at most 512 characters; stored in lower case |
| `cve` | `cve_id` | none | a CVE identifier such as `CVE-2024-3094`, at most 32 characters; stored in upper case |

A field of another item type is refused with 422 at that field (for example `body.package_name` on a `cve` item, or `body.items[2].package_name` in a replace). A field sent as JSON null counts as absent. No text field may start or end with white space.

Give `package_name` as the full name the ecosystem writes, with any scope or group in it: `@types/node` on npm, `org.apache.logging.log4j:log4j-core` on Maven, `github.com/gin-gonic/gin` on Go. A package item matches an advisory by its ecosystem and `package_name`, and by its `version` when it has one. `namespace` is stored but not used for matching, so do not send it: an item with `package_name` `node` and `namespace` `@types` matches advisories for the package `node`, and never those for `@types/node`.

An advisory names a source package on Debian, Ubuntu, Alpine and Alpaquita, so give that name as `package_name` there. An item with the name of a binary package built from it, such as `libssl3` from `openssl`, is accepted and never matches when the two names differ. On Debian and Ubuntu, `dpkg-query -W -f='${source:Package}\n' libssl3` prints the source package of an installed binary package.

A CPE item is a prefix, not a pattern. It matches a CVE when a CPE the CVE names starts with `cpe_normalized`; that can be the CPE of a platform the affected product runs on. Letters match in either case. Every other character stands for itself, so `*` is not a wildcard: `cpe:2.3:a:apache:http_server:` covers every version of the product, while `cpe:2.3:a:apache:http_server:*` covers only a CPE whose version is `*`. End a product's item with the colon, or it also covers products whose names start the same way.

A Red Hat release has a CPE too: `cpe:2.3:o:redhat:enterprise_linux:9:` matches a CVE when Red Hat lists a fix for that release, or gives its state as "Affected", "Will not fix", "Fix deferred" or "Out of support scope". Red Hat names some content of the same release with `a` in place of `o`: add an item for each. From release 10 on, Red Hat gives a fix the minor release (`enterprise_linux:10.1`) and a state the major one (`enterprise_linux:10`): leave out the last colon, `cpe:2.3:o:redhat:enterprise_linux:10`, to cover both. Microsoft's advisories give no CPE, so an item matches a Microsoft product only through the CPEs of NVD or the CVE record.

The check accepts package names of up to 512 characters, but a watchlist package item accepts at most 255. A longer name can be checked but not watched.

A package is unique on a watchlist by ecosystem, package name and version: two versions of one package are two items, and an item without a version can stand beside them. Its identity also includes the namespace. So a replace that changes a package's namespace removes the old item and adds a new one.

What a change does to alerts:

- Change items only while every rule bound to the watchlist has the `status` `active` (`GET /orgs/{org_id}/alert-rules/{id}`). A rule that was just created or enabled, or whose conditions or watchlists changed, is `activating` until its first scan ends. That scan records the CVEs that already match and sends no alert for them, and this includes CVEs added to the watchlist during the scan. To be alerted about CVEs that already match, create the rule, wait until it is `active`, and then push the list.
- CVE items: rules bound to the watchlist stay active and are not re-activated. They consider added CVE items at their next evaluation run, under the ordinary event rules: a CVE that already has an open event for a rule at the same material hash does not fire again. A removed CVE item is evaluated again at the next run too, which can resolve its event.
- Package items with a version: bound rules consider a change at their next evaluation run, as for CVE items. An added item alerts on the vulnerabilities its version already has. After an upgrade (the old version removed, the new one added) the events that no longer apply resolve, and putting the old version back reopens them.
- Package items without a version, and CPE items: adding or removing one starts no scan of the CVEs already in the corpus, and resolves no event at once. An existing CVE is evaluated against the changed list only when some other path selects it: the CVE changes, or it falls inside the two-minute window that the batch and EPSS scans re-read behind their cursors.

A package item without a `version` matches every advisory that names the package. An item with one matches only the advisories that the check (section 3) would list for the package at that version:

- Give the version as the ecosystem writes it, or send `{"item_type": "package", "purl": "pkg:npm/lodash@4.17.21"}`. The server stores and lists the ecosystem, name and version of the URL, not the URL. Beside `purl`, the fields `ecosystem`, `package_name`, `namespace` and `version` are refused.
- A version is taken for npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Hex, Pub and Packagist packages. For any other ecosystem, a Linux distribution's included, and on a CPE or CVE item it is refused with 422, never ignored. For a Linux package, use the check.
- An advisory the check cannot evaluate matches too. `GET /orgs/{org_id}/alert-events?expand=rule` gives each matched item with a version a `verdict` of `affected` or `cannot_evaluate` with a `reason`. An item with `version_not_assessed` can open an alert. Messages mark it “version not assessed” and other undecided matches “not confirmed”.
- Such an event can stay open after an upgrade. An advisory known only from its CVE record (`cna_cannot_clear`) never clears a version; the event resolves when an advisory with version ranges arrives, or when the item is removed.
- An item with a version also matches advisories that name the package only by the package URL in the CVE record. An item without one does not.

The item list (`GET /orgs/{org_id}/watchlists/{id}/items`) answers 404 for a watchlist that does not exist in the org or has been deleted. An empty list with 200 means the watchlist exists and has no items that match the request. The add, both replaces and the item delete also answer 404 for such a watchlist.

The item list pages with `limit` (1 to 50, default 50) and `next_cursor`, ordered by item ID. `next_cursor` is present only when another page follows.

### Through the MCP endpoint

A deployment that enables the MCP endpoint (`MCP_ENABLED`) can also offer the single add and the single delete as MCP tools: `add_watchlist_item` and `remove_watchlist_item`. Each is offered only when the deployment names it in `MCP_WRITE_TOOLS`, and only to a key whose effective role is `member` or higher (a watch-scoped key included). The two replace operations are never offered as MCP tools: one wrong call could empty a large watchlist. `add_watchlist_item` takes a `watchlist_id` and exactly one of `cve_id`, `ecosystem` with `package_name` (and an optional `version`), `purl`, or `cpe`; it reports an item that was already present as a success with `already_present: true`. `remove_watchlist_item` takes a `watchlist_id` and an `item_id` from `list_watchlist_items`.

A write whose request was sent, but whose outcome the tool could not confirm, is a tool error with `code` `write_outcome_unknown`: there was no complete answer, the answer could not be trusted, the server answered 5xx, or the call reached its deadline or was cancelled after sending, unless the client had already received a definitive refusal (404, 409 or 429, the confirmed duplicate of an add included). An answer that was discarded because the call ended stays unknown. The same holds when the tool's reply never reaches the agent. The server may have carried the write out. Before writing again, list the watchlist's items, every page, and compare the exact item (for an add) or the item ID (for a remove). If the listing reports `continuation_unavailable`, a missing item on that incomplete listing proves nothing: read the items through `GET /orgs/{org_id}/watchlists/{id}/items`, or treat the outcome as unresolved. An absent item shows the current state, not who removed it.

A tool error of kind `invalid_input` means the tool refused the input before sending any request, so nothing changed. It has one of three forms:

- A call whose arguments hold the key the call is made with is refused before the input schema is applied, on every tool. The error has a `reason` that says so, has no `field`, and repeats no argument.
- Arguments that do not match the tool's input schema are refused with neither `field` nor `reason`, and no argument is repeated.
- A value that fails the tool's own checks is refused with `field` and `reason` saying which.

### Rule tools through the MCP endpoint

A deployment that enables the MCP endpoint offers a full-scope key three read-only tools for alert rules; a watch-scoped key is offered none of them, as it cannot call the rule routes.

- `list_rules` lists the org's rules (`GET /orgs/{org_id}/alert-rules`), with each rule's conditions exactly as stored. When a single rule is too large for the tool's result, it leaves out whole arrays, never parts of them: first `conditions` (with `conditions_omitted`), then, if that is not enough, `watchlist_ids` (with `watchlist_ids_omitted`), and sets `definition_complete` to false. A missing `watchlist_ids` is not a rule without a watchlist restriction. Read such a rule through `GET /orgs/{org_id}/alert-rules/{id}`.
- `validate_rule` validates a rule without saving it. Validation checks the rule's structure and DSL. A list value must hold at least one string and no null, and a rule holds at most 10 text search conditions (`fts_query`, and `contains`, `starts_with` and `ends_with` on `description_primary` and `affected.package`). Supplying watchlist IDs can satisfy the regex narrowing requirement. Validation does not establish that those IDs are valid UUIDs or identify live watchlists in this organization. Use `dry_run_rule` with the unsaved rule to check the watchlists and evaluate the rule without saving it. `valid: false` is an ordinary result, not a tool error.
- `dry_run_rule` evaluates a saved rule (`rule_id`) or an unsaved one (`rule`), with an optional `lookback_days` from 1 to 365, and writes no event. A saved rule that cannot be evaluated as it is stored is a tool error with status 422 that lists what to correct. The candidate cap is 5,000 before regex post-filtering: when the whole-corpus answer is `partial`, its zero matches establish nothing; narrow the rule or restrict it to watchlists. Read both partial flags: a partial whole-corpus answer can come with a complete look-back, and a partial look-back has `days`, `since`, `basis` and `partial` and no counts. The look-back counts current matches published in the window, excluding CVEs with a missing or future publication date; it does not replay past evaluations, predict notifications or count existing events. The server runs two dry-runs at a time across all orgs (`dry_run_busy`, which the tool waits for) and limits each evaluation statement to ten seconds (`dry_run_time_limit`: narrow the rule or the look-back).

Each request these tools send that the org's rate limiter admits spends one token, a smaller page or a busy retry included; a request the limiter refuses spends none. A tool call that sends no request, because the tool is unknown or its arguments are refused, spends one token too.

### The same tools over stdio

`cvert mcp`, the command-line client's MCP server for an agent host on your own machine, offers the same tools without the endpoint, with these differences:

- `MCP_ENABLED` and `MCP_WRITE_TOOLS` have no effect on it. A write tool is offered when the person who configures the host names it with `--enable-write-tool`.
- The offered tools are fixed when the process first establishes the key's identity. The list does not follow a later change of the key's rights: a call the server no longer allows is refused, and a tool the key has gained is missing until the process restarts.
- A process that could not reach the server at startup has no tools until a later request for the tool list, or a tool call, succeeds in asking `whoami`. That extra `whoami` spends one token.
- A tool call that sends no request spends nothing.
- Its calls send one request at a time.
- A write whose call the host cancels, or that is running when the process ends, can take effect without an answer. List the items before writing again, as above.

`docs/client.md` in the repository describes its setup, exit codes and limits.

## 7. Errors and recovery

Every error the application itself answers is an RFC 9457 problem document (`application/problem+json`). Two kinds of response are not: a path the router does not know, or a method a route does not support, gets the router's plain 404 or 405. Keep the status of any unexpected response, even when its body does not decode as a problem.

Keep these members of a problem:

- `type`: the problem type, when the error has one. An error with no type has no `type` member.
- `status`: the HTTP status.
- `detail`: a sentence for a person. Do not parse it.
- `errors`: for a validation error, entries each with `location` (such as `body.items[3].cve_id` or `query.limit`) and `message`. It is optional. It can be absent: an unknown `ecosystem` on `GET /cves` is refused with 422 and no `errors`. It can name only the first defect: a whole-list replace stops at its first invalid item. Handle a problem with no `errors`, and expect a corrected request to be refused for another defect.
- The `Retry-After` response header, when present: whole seconds to wait.
- The `X-Request-Id` response header: quote it when you report a problem to the operator. Quote the ID the response returns, not one you sent: the server replaces a sent ID that holds a credential, is longer than 256 bytes, or holds other than printable ASCII. The server can also replace an ordinary ID when more than 16 distinct credential values are presented, or when Cookie headers name an authentication cookie but Go parses no cookies.

Recover by the problem `type`, never by the text of `detail` or `message`.

Problem types an agent can meet on the operations of section 2:

| Problem type | Status | Meaning | What to do |
|---|---|---|---|
| `urn:cvert:error:org_suspended` | 403 | A site admin has suspended the key's org. Every request with the key to a route that authenticates it is refused. | Stop. Tell the operator. Do not retry automatically. |
| `urn:cvert:error:key_scope` | 403 | The key's scope does not allow the operation. | Do not retry. Use a full-scope key, or stay within the operations whose `x-api-key-scopes` lists `watch`. |
| `urn:cvert:error:rate_limited` | 429 | The request bucket is empty: the org's, or on the `/cves` routes the one for CVE reads (section 7). | Wait the `Retry-After` seconds, then continue. |
| `urn:cvert:error:invalid_cursor` | 400 | The server cannot decode the cursor or `after` value. | List again from the first page. A feed poller starts again without `after` and reconciles by event `id`. |
| `urn:cvert:error:watchlist_item_exists` | 409 | An identical item is already on the watchlist. | Treat the item as present. |
| `urn:cvert:error:candidate_limit_exceeded` | 422 | The check reads more candidate rows or bytes than one request may. | Split the items over several requests. A single item that still fails: stop and report it. |
| `urn:cvert:error:check_busy` | 503 | Every check slot is in use. The body was read, but no candidate rows were. | Wait the `Retry-After` seconds and send the same request. |
| `urn:cvert:error:check_time_limit` | 503 | The check did not finish within its time limit, or the request was cancelled. Nothing was answered. | Split the items. Do not send the same request unchanged. A single item that still fails is unanswered in this run: stop and report it. |
| `urn:cvert:error:dry_run_busy` | 503 | Every dry-run slot of the server is in use. | Wait the `Retry-After` seconds and send the same request. |
| `urn:cvert:error:dry_run_time_limit` | 503 | A dry-run query ran past its time limit. | Narrow the rule or the look-back before sending again. |

Errors with no problem type:

| Status | Meaning | What to do |
|---|---|---|
| 400 | A malformed query string (a semicolon separator, a bad percent escape), a null byte or invalid UTF-8 in the path or the query, a credential in the URL, a path ID that is not a UUID, a body that is not valid JSON or holds invalid UTF-8 or an unpaired surrogate escape, an invalid filter, order, expand or limit value on the alert-event list, an invalid status filter on the alert-rule list, an invalid `item_type` on the item list. | Fix the request. |
| 401 | No credential, or one the server does not accept: an unknown, revoked or expired key, or a disabled creator. | Do not retry with the same key. Tell the operator. |
| 403 | The effective role is below the operation's `x-min-role`, the key belongs to another org, or the creator is not an active member of the org. | Do not retry unchanged. Call `whoami` to read the current role. |
| 404 | The resource does not exist in the org, or has been deleted. | Do not retry. |
| 409 | A conflict other than `watchlist_item_exists` (section 6). | Read section 6. |
| 413 | The request body is larger than 1 MiB. | Send a smaller body. For the check, split the items. |
| 422 | Validation failed, such as a text over its `maxLength` or one that holds a NUL character. `errors[].location`, when present, names a defect; it can be absent or name only the first. | Fix what it names, and expect another pass. |
| 503 | On a dry-run: this server cannot run dry-runs, because alert evaluation is not configured. | Do not retry. |

A 503 is not one thing. Only `check_busy` and `dry_run_busy` are worth sending again unchanged, after `Retry-After`. Do not retry every 503.

In the OpenAPI document, the eighteen agent operations of section 2 (all but the public guide and the OpenAPI document) declare their expected error responses, with the problem types each carries and the `Retry-After` header where it applies. Each keeps a `default` response for other failures, such as 500.

### Rate limiting

Each org has one request bucket. Every key and every browser session acting in the org spends from it. `whoami` gives its size: the bucket refills at `requests_per_minute` and holds at most `burst` requests. Both are -1 for an org whose rate is unlimited: it has no bucket, and none of its requests is refused for its rate.

Among the operations of section 2, these requests spend one request from the bucket:

- every request to a route under `/orgs/{org_id}/`, after the server has checked that the caller is a member of the org. A request that is then refused because the operation needs a higher role has spent its request.
- `GET /whoami` with an API key.

These requests spend nothing from the bucket: the `/cves` routes, `GET /whoami` with a browser session, `POST /orgs`, and the public routes.

The `/cves` routes have buckets of their own, and each request spends one request. All API keys of an org share one, with the `requests_per_minute` and `burst` that `whoami` reports; with an unlimited rate there is none. So on a rate of 60 a minute, a key can read 10 pages of `GET /cves` at once and then one page a second, and org-scoped requests are not slowed by it. A browser session spends from a bucket of its user's instead: 300 requests a minute, 50 at once, on every tier.

Push ingest (`POST /orgs/{org_id}/ingest`), which is not one of the operations of section 2, is charged differently: one request for each patch, with its own refusals and waits. The description of `org.rate_limit` in the `whoami` response schema of the OpenAPI document states its rules.

On 429 with problem type `urn:cvert:error:rate_limited` from an operation of section 2, `Retry-After` is the whole seconds until the bucket that refused holds a request again. The wait reserves nothing: another caller of that bucket can spend the request first.

Two other 429s can reach an agent. Neither has a problem type:

- The daily AI quota, on the AI routes. `Retry-After` is the seconds until the next 00:00 UTC.
- The delivery replay limit, on `POST /orgs/{org_id}/deliveries/{id}/replay` (admin role): at most 10 replays per org in one hour. It sends no `Retry-After`.

## 8. Limits in one place

| Limit | Value | Unit | Applies to | Source |
|---|---|---|---|---|
| Request body size | 1,048,576 | bytes | every request with a body | `server.go middleware.RequestSize(1 << 20)` |
| Items per check request | 500 | items | `POST /orgs/{org_id}/check` | `maxCheckItems` |
| Candidate rows per check request | 200,000 | rows | `POST /orgs/{org_id}/check` | `store.defaultCheckLimits.RequestRows` |
| Candidate row data per check request | 134,217,728 | bytes | `POST /orgs/{org_id}/check` | `store.defaultCheckLimits.RequestBytes` |
| Candidate rows per check item | 50,000 | rows | `POST /orgs/{org_id}/check` | `check.DefaultLimits.ItemRows` |
| Ranges per advisory for one check item | 1,000 | ranges | `POST /orgs/{org_id}/check` | `check.DefaultLimits.AdvisoryRanges` |
| Advisories listed per check item | 100 | advisories | `POST /orgs/{org_id}/check` | `check.maxListedAdvisories` |
| Matched ranges listed per advisory | 20 | ranges | `POST /orgs/{org_id}/check` | `check.maxMatchedRanges` |
| Package name length in a check item | 512 | characters | `POST /orgs/{org_id}/check` | `check.maxNameLen` |
| `target_id` length | 256 | characters | `POST /orgs/{org_id}/check` | `maxTargetIDLen` |
| Target records per check result | 5 | records | `POST /orgs/{org_id}/check` | `check.MaxTargetRecords()` |
| Check time limit | 30 | seconds | `POST /orgs/{org_id}/check` | `checkTimeout` |
| Checks running at once on a server | 1 | requests | `POST /orgs/{org_id}/check` | `maxConcurrentChecks` |
| Dry-runs running at once on a server | 2 | requests | both alert-rule dry-runs | `maxConcurrentDryRuns` |
| CVE search page size, default | 25 | CVEs | `GET /cves` | `ListCVEsInput.Limit default` |
| CVE search page size, maximum | 100 | CVEs | `GET /cves` | `ListCVEsInput.Limit maximum` |
| CVE search text (`q`) length | 1,000 | characters | `GET /cves` | `ListCVEsInput.Q maxLength` |
| Alert event page size, default | 100 | events | `GET /orgs/{org_id}/alert-events` | `defaultAlertEventLimit` |
| Alert event page size, maximum | 1,000 | events | `GET /orgs/{org_id}/alert-events` | `maxAlertEventLimit` |
| Alert event page size with `expand=rule`, maximum | 100 | events | `GET /orgs/{org_id}/alert-events` | `maxExpandedRuleLimit` |
| Alert rule page size, default and maximum | 20 | rules | `GET /orgs/{org_id}/alert-rules` | `maxAlertRulePage` |
| Text search conditions per rule or saved search | 10 | conditions | alert rule create, update, validate and unsaved dry-run; saved searches | `dsl.MaxTextSearches` |
| Watchlist page size, default and maximum | 20 | watchlists | `GET /orgs/{org_id}/watchlists` | `maxWatchlistPage` |
| Watchlist item page size, default and maximum | 50 | items | `GET /orgs/{org_id}/watchlists/{id}/items` | `maxWatchlistItemPage` |
| Items or CVE IDs per replace request | 10,000 | items | both watchlist replaces | `maxReplaceWatchlistItems` |
| Watchlist `package_name` length | 255 | characters | watchlist item add and replace | `maxWatchlistPackageNameLen` |
| Watchlist `namespace` length | 255 | characters | watchlist item add and replace | `maxWatchlistNamespaceLen` |
| Watchlist `cpe_normalized` length | 512 | characters | watchlist item add and replace | `maxWatchlistCPELen` |
| Watchlist `cve_id` length | 32 | characters | watchlist item add and both replaces | `maxWatchlistCVEIDLen` |
| Watchlist `version` length | 256 | characters | watchlist item add and replace | `maxWatchlistVersionLen` |
| `/cves` requests of one user's browser sessions | 300 | requests a minute | `/cves` routes | `corpusSessionRequestsPerMinute` |
| Delivery replays per org per hour | 10 | replays | `POST /orgs/{org_id}/deliveries/{id}/replay` | `replayMaxPerHour` |

The org's request rate and burst are not fixed numbers: read them from `whoami` (section 7).
