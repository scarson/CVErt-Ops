# cvert, the command-line client

`cvert` is a command-line client of the CVErt Ops REST API, for scripts and for people at a terminal. It calls the API with an API key through the client in `internal/apiclient`, and links no server code: it is a separate binary from `cvert-ops`.

The application has no users besides its developers, so the JSON output and the exit codes carry no compatibility promise until a release says otherwise.

What the REST operations answer, and what each key may call, is in the agent guide, `docs/agents.md` (also served at `/api/v1/agents.md`). This page describes the client only.

## Commands built so far

| Command | Request |
|---|---|
| `cvert whoami` | `GET /whoami` |
| `cvert cves search [flags]` | `GET /cves` |
| `cvert cves get <id>` | `GET /cves/{id}` |
| `cvert cves sources <id>` | `GET /cves/{id}/sources` |
| `cvert cves fix-status <id>` | `GET /cves/{id}/fix-status` |
| `cvert check [FILE\|-]` | `GET /whoami`, then `POST /orgs/{org}/check` in batches |
| `cvert events list [flags]` | `GET /whoami`, then `GET /orgs/{org}/alert-events?order=asc&expand=cve,rule` (with `--newest`, the default order) |
| `cvert watchlists list [flags]` | `GET /whoami`, then `GET /orgs/{org}/watchlists` |
| `cvert watchlists items list <watchlist-id> [flags]` | `GET /whoami`, then `GET /orgs/{org}/watchlists/{id}/items` |
| `cvert watchlists items add <watchlist-id> (--cve ID \| --package ECO/NAME \| --purl PURL \| --cpe CPE)...` | `GET /whoami`, then `POST /orgs/{org}/watchlists/{id}/items`, one per item |
| `cvert watchlists items remove <watchlist-id> <item-id>...` | `GET /whoami`, then `DELETE /orgs/{org}/watchlists/{id}/items/{item_id}`, one per item |
| `cvert watchlists items replace <watchlist-id> (--file FILE \| --trivy FILE \| --cyclonedx FILE)` | `GET /whoami`, then `PUT /orgs/{org}/watchlists/{id}/items` |
| `cvert watchlists items replace <watchlist-id> --cves FILE` | `GET /whoami`, then `PUT /orgs/{org}/watchlists/{id}/cve-items` |
| `cvert rules list [flags]` | `GET /whoami`, then `GET /orgs/{org}/alert-rules` |
| `cvert rules validate [FILE\|-]` | `GET /whoami`, then `POST /orgs/{org}/alert-rules/validate` |
| `cvert rules dry-run <rule-id> [--lookback-days N]` | `GET /whoami`, then `POST /orgs/{org}/alert-rules/{id}/dry-run` |
| `cvert rules dry-run --file FILE [--lookback-days N]` | `GET /whoami`, then `POST /orgs/{org}/alert-rules/dry-run` |
| `cvert mcp [--enable-write-tool NAME]...` | `GET /whoami`, then the requests of the tools an agent host calls |

The design is `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` (section 5: commands, output, exit codes, retries); the decisions and the order of delivery are in `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`.

## Installation

From a checkout, with Go installed:

```sh
go build -o cvert ./cmd/cvert
```

This needs neither Node nor the web build: `cmd/cvert` does not link the embedded web UI. `go install github.com/scarson/cvert-ops/cmd/cvert@<commit or branch>` builds the same binary from the module proxy; the repository has no release tags yet.

The container image carries the client at `/cvert` beside the server:

```sh
docker run --rm --entrypoint /cvert \
  -e CVERT_URL=https://cvert.example.internal -e CVERT_API_KEY \
  <image> whoami
```

`cvert --version` prints the client's version: the `VERSION` build argument for the image, otherwise the version Go records in the build (a module version for `go install`, the commit for a build in a checkout), otherwise `dev`. The Compose files pass `CVERT_OPS_VERSION` as `VERSION`, so an image they build reports that for both binaries, or `dev` when it is not set. `cvert whoami` shows the server's version in `server.version`; compare the two when a client and a server may come from different commits.

## Configuration

| Setting | Source | Rules |
|---|---|---|
| Server URL | `CVERT_URL`, or `--url` (the flag wins) | The base URL, such as `https://cvert.example.internal`. A path prefix is kept and `/api/v1` is appended once. A URL with userinfo, a query string or a fragment is refused. Plain `http://` is allowed only to a literal loopback IP address, such as `http://127.0.0.1:8080` or `http://[::1]:8080`; `http://localhost` is refused, because that name can resolve to another address and the key would then cross the network in clear text. Remote use needs a TLS-terminating proxy, such as the production compose stack's Caddy. |
| API key | `CVERT_API_KEY`, or `CVERT_API_KEY_FILE` naming a file that holds it | Exactly one of the two. A file's content is trimmed of surrounding whitespace. The key must be `cvo_` and 64 lower-case hex characters. No flag takes the key, so it never appears in a command line or shell history. A diagnostic about either setting, a malformed key included, names the variable the key came from and never its value, the file's path or the file's content. |
| Private CA | `CVERT_CA_FILE` | Optional. A PEM file whose certificates are trusted in addition to the system roots, for a server behind a proxy with a certificate from a private CA. |
| Web UI base | `CVERT_WEB_URL` | Optional, read by `cvert mcp` only, for the links in tool results. Defaults to the server URL without a trailing `/api/v1`. An absolute `http` or `https` URL; userinfo, a query string or a fragment is refused, and so is a base that holds the key. |

Every configuration error exits 2 and sends nothing. The `cves` commands need no org. `check`, `events list`, the `watchlists` commands and the `rules` commands ask `whoami` once for the key's org, and need a key that belongs to one; every flag and ID is checked before that request.

The client sends the key as `Authorization: Bearer`, keeps no cookies, follows no redirect (a redirect is an error), and sends `User-Agent: cvert/<version>`. Each request has 60 seconds. It never logs a request body or the key, and it never writes the key to stdout or stderr: if any text it is about to write holds the value of `CVERT_API_KEY`, the value of `CVERT_API_KEY_FILE` or the content of that file (each as given, trimmed, and line by line trimmed, each form when it is at least 8 bytes long, whether or not it is a valid key), that text is withheld, a fixed message says so, and the command exits 1 whatever its exit code would have been. The check finds these values written literally, as Go's `%q` quoting prints them, and, on stdout, in a JSON string with escapes; other encodings of the key, such as base64, are not detected.

## Output

`--output json`, the default, prints the server's response body unchanged, followed by a newline, for `whoami`, the `cves` commands, `rules validate` and `rules dry-run`; `cves search`, `events list`, the watchlist lists and `rules list` print the server's `{items, next_cursor}` envelope unchanged, except that a first `events list` poll in feed order that matched nothing, which the server answers without a `next_cursor`, is printed with `"next_cursor": null`. `check` prints the merged result of its batches (below).

`--output table` prints fixed columns for a person. It is not a stable interface: scripts use JSON. Every control character in a cell is shown as `?`, and a cell longer than 128 code points is cut to 127 and an ellipsis; JSON values and cursors are never cut.

| Command | Columns |
|---|---|
| `cves search` | CVE, severity, CVSS v3, EPSS, KEV, modified |
| `cves get` | One row per affected range: ecosystem or CPE, package or product, introduced, fixed (the exclusive upper bound), last affected (the inclusive upper bound, a version that is still affected). When the CVE Numbering Authority (CNA) published products, which can be the only affected data before NVD analyses the CVE, a second table follows, with one row per version entry, or one for a product listed without versions: `vendor:product`, package, version, less than, less than or equal, status, changes, other versions. The table also holds the products Microsoft's own advisory names, when the CVE record names none of Microsoft's. An entry can state versions that are not affected, so read a row's bounds with its status. Changes are the versions inside the range where the status changes, and other versions is the status of every version the entry does not mention |
| `check` | One row per listed advisory: index, component, status, advisory, verdict, priority, fixed version. An answered item that lists no advisory, and an unanswered item, each get a row of their own. |
| `events list` | Event ID, state (`open` or `closed`, from `last_match_state` alone), CVE, rule name, severity, KEV, first fired. Without the CVE context, severity and KEV show `-` (unknown, not "no"); without the rule context, the rule name shows `-`. |
| `watchlists list` | Watchlist ID, name, item count, updated |
| `watchlists items list` | Item ID, type, value (`ecosystem/package` for a package, the normalized CPE, or the CVE ID) |
| `rules list` | Rule ID, name, status, logic, condition count (the number of elements of `conditions`) |

`whoami`, `cves sources`, `cves fix-status`, `rules validate` and `rules dry-run` print JSON whatever `--output` says, with a note on stderr.

Errors go to stderr as one line, `cvert: <message>`, followed for an API error by the problem's `type`, `title`, `detail`, each error's location and message, `retry-after` when the server sent one, and the `request-id`. When the TLS certificate of the server, or of an `https://` proxy, cannot be verified, a `cause` line says which and why in plain words: it is not trusted (`CVERT_CA_FILE` can name a private authority's certificate), is for another host name, has expired or is not valid yet (itself or the authority that signed it), or could not be verified for another reason. Nothing but the result goes to stdout. An enum value the client does not know is kept in the output as received and named in a note on stderr.

### `cves search`

Filters mirror the endpoint's: `--q`, `--severity` (repeat it, or separate values with commas), `--date-from`, `--date-to`, `--cwe`, `--ecosystem`, `--package` (needs `--ecosystem`), `--kev`, `--kev-ransomware`, `--kev-added-since`, `--exploit`, `--cvss-min`, `--cvss-max`, `--epss-min`, `--epss-max`, `--limit` (at most 100), `--cursor`. The boolean filters send `true`, or `false` when given as `--kev=false`. A filter given with an empty value, as `--ecosystem "$ECOSYSTEM"` with `ECOSYSTEM` unset expands, exits 2 before any request, and so does an empty severity in a list: without the filter, the search would match more CVEs than asked for. An empty or blank ID given to `cves get`, `cves sources` or `cves fix-status` exits 2 as well, not 3: it is not a record that was looked for and not found.

`--cursor` continues from a `next_cursor` printed earlier; an empty `--cursor` starts from the first page. `--all` follows `next_cursor` and prints one envelope, `{"items": [...], "next_cursor": ...}`, holding every item and the cursor to continue from. The same `--all` rules apply to every list command (`events list` in feed order adds one, below). With `--output table`, the table goes to stdout and one note on stderr gives the cursor to continue from, and says what stopped `--all` (for `/cves`, the watchlist lists and `rules list`, "with more to read"; for the feed, that another poll is needed to learn whether more remains); the note is written only when the table is delivered, never after a table withheld for holding a key setting's value or one that could not be written:

- After each page, the walk is complete on an empty page (the cursor it carried is printed) or a page without a cursor. Otherwise it stops with `"truncated": true` after 10,000 items, or once the encoded items it gathered reach 16 MiB (after the page that crosses it, so the output can approach twice that). A walk that ends complete is never marked truncated, even at exactly 10,000 items. Each page asks only for what is left of the 10,000, so the printed cursor never skips an item. A truncated walk exits 0; continue from its cursor.
- When a page fails part-way, the items gathered so far are printed with the last cursor the server gave, and the command exits with that failure's code; the envelope then has no `truncated` member, which does not mean the walk is complete. A failure of the first page prints nothing to stdout.
- After a page was read, a later failure's own text can quote that page's cursor (a redirect's location, a problem's detail, a transport error's request URL), so the whole failure report, and any advice that names the last good cursor, is printed only when the output holding the page is delivered. When that output is withheld (it held a key setting's value) or cannot be written, stderr gets instead a summary of the failure's operation, kind and HTTP status, when one was received, and no error text. Advice that names no cursor is kept: a refused cursor keeps its restart advice, an oversized successful `events list` response gets the advice to resume from your last committed cursor, or from the beginning if you have none, and other failures get no advice. When stdout cannot be written, the command keeps the failure's exit code; when output is withheld, it exits 1, as every withheld output does.
- `--limit` cannot be used with `--all`, which chooses the page size itself (100 for `/cves` and events, 20 for watchlists, 50 for watchlist items, 20 for rules).

Results are ordered by modification time, newest first, so a CVE modified while `--all` walks the pages moves above the walk and is missed. A script that needs every material change polls with `--date-from` and an overlap. A change to only the description, the source's status wording, the references or the EPSS score does not move a CVE's modification time.

### `events list`

`events list` reads the org's alert events with the CVE and rule context (`expand=cve,rule`). In feed order, the default, it is a feed: each entry is one event's current state, at the feed position of its latest change (first fire, reopen, resolve, or a move to a new CVE ID), not a history of changes. `--newest` lists newest first fire first, for a person browsing, and pages with `--cursor`; feed order pages with `--after`. The two cursor kinds never mix: `--cursor` in feed order, and `--after` with `--newest` (even empty), are refused with exit 2.

Filters: `--rule` (a rule ID), `--cve` (a CVE or advisory ID, compared exactly), `--open` or `--closed` (not both), `--since` (an RFC 3339 time, compared with `last_fired_at`), and `--limit` (1 to 100, default 100). An empty `--after` starts from the beginning.

To keep a copy of the events in step:

1. Poll without `--after`. Upsert each entry into your copy by event `id`, processing entries in the printed order, so that the last occurrence of an ID decides its state: an event that changes while `--all` walks the pages can appear twice, and every occurrence is printed.
2. Commit the effects of the page, then store its `next_cursor`. Store it only after the commit, so that a crash does not skip a page.
3. Poll again with `--after` set to the stored cursor, with the same filters as the poll that produced it.
4. Read the events again without `--after` from time to time, matching them by `id`: retention deletes events that resolved long ago and old open events that can no longer resolve, and a deletion has no feed entry.

Rules:

- A first poll that matched nothing prints `"items": []` and `"next_cursor": null`: poll again later without `--after`. Every poll with a non-empty `--after` prints a `next_cursor`, also when it shows no entry; store that one. The client keeps no cursor file: it prints the cursor and takes it back through `--after`.
- `--open` hides resolves: a poller that must see an event close does not filter on state. `--since` compares `last_fired_at`, which a resolve does not change, so it can hide a recent resolve.
- `last_match_state` true means open. Never read an event's state from its rule's deletion or from `suppress_delivery`.
- Caught up: a successful single feed page shorter than the `--limit` it asked for means caught up, for those filters, when the page was read; a full page means poll again. A successful feed-order `--all` walk without `truncated` ended at a short page (or an empty one) and has caught up. A truncated walk stopped at the 10,000-item or byte bound; because a full feed page carries a cursor whether or not anything follows it, the walk cannot tell whether more remains, so resume at once from its printed cursor and poll again. A non-zero exit never establishes completion, even when the output holds a short page or no `truncated` member.
- A cursor the server cannot use (400, problem type `urn:cvert:error:invalid_cursor`) exits 8. Start again without `--after` and reconcile your copy by event ID; the client never restarts by itself. Under `--newest`, list again without `--cursor`.
- A success response larger than the 16 MiB the client reads exits 1. When the failed request asked for more than one event, call again from the same position with the same filters and a smaller `--limit` (during `--all`, retry one page without `--all`). At `--limit 1` it is one event's data: read it through `GET /api/v1/orgs/{org_id}/alert-events?order=asc` with the same `after` and filters, `limit=1` and no `expand` (under `--newest`, with the same `cursor` and the default order), process the event, and only then store a position past it. A response over the limit with an error status exits 1 with no such advice. After a page was read in this command, the advice that names the last good cursor follows the delivery rule of the list output section above. `--limit` is read in base 10, as the server reads it: `010` is 10, and a value that is not a whole number in range is refused at each occurrence, so `--limit --closed` or `--limit x --limit 10` exits 2.
- Polling spends the org's rate limit, `whoami` included, and is paced like every org-scoped command (below).

### `watchlists list` and `watchlists items list`

`watchlists list` lists the org's watchlists, and `watchlists items list <watchlist-id>` one watchlist's items, with `--cursor`, `--all` and `--limit` (1 to 20 for watchlists, 1 to 50 for items); `--type package|cpe|cve` lists items of one type. A watchlist ID that is not a UUID, a `--limit` outside the route's bounds, `--limit` with `--all`, and an empty or unknown `--type` exit 2 before any request. A cursor the server cannot use exits 8: list again without `--cursor`.

### Changing a watchlist's items

Wait until every rule bound to the watchlist is `active` (`rules list` shows the status) before adding CVEs that should alert. While a rule is `activating`, its first scan records the CVEs that match, those added meanwhile included, and sends no alert for them.

These commands need a key whose role is member or above (a watch-scoped key may use them), and print JSON whatever `--output` says. Every item, ID and input is checked before the first request (a UUID must be the whole argument, and every item value valid UTF-8), and nothing is sent when any is refused (exit 2).

- `watchlists items add <watchlist-id>` takes repeatable `--cve ID`, `--package ECOSYSTEM/NAME`, `--purl PURL` and `--cpe CPE` flags, kept in the order given across types. `--package` splits at the first `/`, so `npm/@scope/name` is ecosystem `npm` and package `@scope/name`. NAME is the full name as the ecosystem writes it, any scope or group included (`Maven/org.apache.logging.log4j:log4j-core`), because an item matches advisories by its ecosystem and whole name; an ecosystem name must be one the server knows, compared exactly (`npm`, not `NPM`). On Debian, Ubuntu, Alpine and Alpaquita, NAME is the source package's name (`Debian/openssl`): their advisories name source packages, so an item with the name of a binary package that differs (`Debian/libssl3`) is added and never matches. `--package` matches every version. `--purl pkg:npm/lodash@4.17.21` adds the package at that one version, so that alerts fire only for the advisories that affect it or that cannot be evaluated for it: the matched item of an alert event says which, with the reason (the agent guide, section 6, has the ecosystems that take a version). CPE is a CPE 2.3 prefix, not a pattern: `cpe:2.3:a:apache:http_server:` covers every version of the product, and `*` stands only for itself (the agent guide, section 6, has the rules, and those for Red Hat releases). CVE IDs are sent in upper case and CPEs in lower case, as the server stores them. It sends one request per item, in order, and prints `{"added": [...], "already_present": [...]}`: the server's item for each add that succeeded, and the requested item (type and value, without an ID) for each the server answered 409 with problem type `urn:cvert:error:watchlist_item_exists`. Any other failure, another 409 included (such as a package already listed with another namespace), stops the command: it prints what was handled before it and exits with the failure's code.
- `watchlists items remove <watchlist-id> <item-id>...` deletes one item at a time and prints `{"removed": [...]}`. It stops at the first failure. A 404 exits 8: the server answers it alike for an item already gone, a mistyped ID and an item on another watchlist.
- `watchlists items replace <watchlist-id> --file FILE` replaces the whole list with the endpoint's own body, `{"items": [...]}`, decoded strictly: one object, member names matched exactly, no repeated or unknown member (a top-level `$schema` is ignored), no trailing data, valid UTF-8 and no unpaired surrogate escape. Each item is checked as the server checks it; a null optional field counts as absent, and an empty namespace as none. Give a package's scope or group in `package_name` and leave `namespace` out: it is stored but not used for matching, so `node` with namespace `@types` matches the package `node`, never `@types/node`.
- `watchlists items replace <watchlist-id> --trivy FILE` and `--cyclonedx FILE` replace the whole list, CVE and CPE items included, with the packages that a Trivy JSON report or a CycloneDX JSON document lists, each at its version. Use a watchlist that holds nothing else.
  - A package is read from its package URL and sent once. The scanned project itself is included when the input gives it a package URL with a version.
  - Packages that cannot be items are left out, and notes on stderr count them by reason: a type whose versions a watchlist does not take yet (Linux distribution packages among them), a package URL without a version or with a part a watchlist does not take (such as a `repository_url` or a subpath), an address in place of a version (as npm lock files can have), and no package URL. An npm alias becomes the package it installs. The notes name up to five of each, and leave out a URL's address and a package URL's qualifiers, which can hold credentials. A list filled from a container image therefore covers its language packages, not its distribution packages.
  - A Trivy report must list every package: scan with `--list-all-pkgs`, which current versions of Trivy do by default. Without the list, a report holds only the packages with a known vulnerability, and a replacement would remove the others. The command therefore refuses a report that has a language target, or a vulnerable target, without its packages, and one that scanned an operating system and lists no package at all (exit 2, with `--allow-empty` too). It cannot tell that a scan was limited, by `--pkg-types` or `--skip-dirs` for example, or that a report without packages comes from a scan for something else, such as secrets.
  - A CycloneDX document can come from any scanner, in JSON. It must have a `components` list. Components inside components are read, and so is the component the document describes, unless it is a container. When the document's `compositions` declare something incomplete, a note says so and the replacement goes ahead; a document that is incomplete without saying so is not recognised.
- `watchlists items replace <watchlist-id> --cves FILE` replaces only the CVE items, leaving package and CPE items alone, through the CVE-only route. FILE holds one CVE ID per line, the shape `jq -r` produces from a scanner report: each line is trimmed and upper-cased, blank lines and one UTF-8 byte order mark at the start of the input are skipped, a repeated ID is sent once, and any other line refuses the whole input, as does one that is not UTF-8 (UTF-16 is named). A server without that route answers 404 or 405 (exit 8); the command never falls back to the whole-list replace, never splits the list, and never reads, diffs and writes.
- Exactly one of `--file`, `--trivy`, `--cyclonedx` and `--cves`, given once with a filename (or `-` for stdin). A replacement holds at most 10,000 items and 1 MiB as the client encodes it. The whole input must be read: a read error exits 2 with nothing sent, even after a valid prefix. An input with no item would clear the list, so it is refused unless `--allow-empty` says the list really is empty; `--allow-empty` applies only to an input read completely.
- The output of a replace is the server's counts, `{"added", "removed", "unchanged"}`. When the request had to be sent again after a failed connection, the counts are those of the last answer, and a note on stderr says so: they can show as unchanged what an earlier attempt changed.

The CVE-only replace suits one writer holding a complete, authoritative snapshot, such as a scheduled scan of one host: it replaces every CVE item, those added by hand included. `--allow-empty` cannot tell a failed scanner that printed a valid but incomplete list from a complete one, so a pipeline finishes the scan and the extraction, and checks that both succeeded, before it runs the replacement; checking a pipeline's status after its last command has already changed the watchlist is too late:

```sh
trivy image --format json -o scan.json registry.example.internal/app:1.4 \
  && jq -r '[.Results[]?.Vulnerabilities[]?.VulnerabilityID | select(startswith("CVE-"))] | unique | .[]' scan.json > cves.txt \
  && cvert watchlists items replace "$WATCHLIST" --cves cves.txt
```

To be alerted about the packages of an image or a project at their versions, instead of the CVEs one scan found, fill a watchlist of its own from the package list, and run it again after each build:

```sh
trivy image --format json --list-all-pkgs -o scan.json registry.example.internal/app:1.4 \
  && cvert watchlists items replace "$WATCHLIST" --trivy scan.json
```

When a write's outcome is unknown, the command says so: a request that got no complete answer, a success answer the client could not read or refused (too large, malformed, or not the item asked for), or a 5xx answer (a gateway's 502 or 504, or a server that failed to encode its answer) can follow a change the server committed. A request refused for a TLS certificate was never sent, so its outcome is known. The exit code stays the failure's own. A success answer the client could not read or refused, and a 5xx answer, are never followed by another attempt. A recognised transient connection failure before any response (see "Retries and rate limits" below) allows one more attempt of either replace, and never of an add or a remove. For add and remove, the output lists only the items confirmed before it; list the watchlist's items to see the rest. For a replace, sending the same complete snapshot again is safe while the snapshot is still authoritative and no change made since within its scope needs keeping: an item added since, by hand or by another writer, would be removed. When a replace fails after more than one request was sent (an attempt whose connection failed, then a refusal such as a rate limit under `--max-wait 0`), the command warns that an earlier attempt may have committed, and keeps the final failure's exit code.

### Rules

`rules list` lists the org's alert rules, newest first, with `--cursor`, `--all`, `--limit` (1 to 20) and `--status draft|activating|active|error|disabled`, which `--all` sends with every page. An unknown or empty `--status`, `--status` given twice (the server refuses a repeated status too), a `--limit` outside 1 to 20 and `--limit` with `--all` exit 2 before any request. `--all` prints one envelope built from the pages' items as the server sent them: every number keeps all its digits, though whitespace and escaping can differ from the server's. A cursor the server cannot use exits 8: list again without `--cursor`.

`rules validate [FILE|-]` and `rules dry-run --file FILE` read a rule, `{"logic", "conditions", "watchlist_ids"}`, from a file or from stdin (`-`; `validate` also reads stdin when given no argument). Before `whoami`, the input is refused with exit 2 unless it is one JSON object of at most 1 MiB (1,048,576 bytes: one byte more refuses the whole input, which is never cut), with no repeated member name at any depth, valid UTF-8, no unpaired surrogate escape and nothing after it but whitespace. A read error refuses it too, even after a complete object. Nothing else is checked locally: the bytes are sent unchanged, numbers included, and member names, fields and operators are the server's to judge. The server answers an unknown top-level member with 422 and other decoding failures with 400 (exit 8), ignores a top-level `$schema`, and reports a fault of the rule's logic or conditions in the validation, as `valid: false`: an unknown condition member, field or operator, a member that is missing or of the wrong JSON type, a condition that is no object, and a value its operator does not take. `in`, `not_in`, `contains_any` and `contains_all` take a list of at least one string: an empty list, `null` and a `null` item are refused on every field. Each error has the `index` of its condition, or -1, and a `field`: the condition's field, or the member at fault (`logic`, `operator`).

- `rules validate` prints the validation as the server sent it. A validation response with `valid: false` exits 10, after printing it. A request body the server rejects exits 8. Validation checks the rule's structure and DSL, its limits included: for example, a rule holds at most 10 text search conditions (`fts_query`, and `contains`, `starts_with` and `ends_with` on `description_primary` and `affected.package`). It does not check that watchlist IDs are UUIDs or name the org's watchlists: an unsaved dry-run does.
- `rules dry-run <rule-id>` evaluates a saved rule, and `rules dry-run --file FILE` an unsaved one, against the stored CVEs; nothing is written. Give exactly one of the two; a rule ID must be a whole UUID. `--lookback-days N`, a whole number from 1 to 365 read in base 10 and given once, adds a look-back block. For a saved rule it is the body's only member, and without it no body is sent. For a file, the client adds `"lookback_days":N`, with N in plain decimal (`--lookback-days 030` sends 30), as the object's last member and keeps every other byte. A file with its own top-level `lookback_days` (any value, `null` included, under any spelling of the name) given with the flag exits 2, and so does a file that would pass 1 MiB with the member added. A file's own `lookback_days` is sent as written, and the client expects the look-back the server reads from it: `3e1` is 30 days, while a fraction or a value out of range is the server's to refuse (400 or 422, exit 8).
- A dry-run counts the CVEs the rule matches now. The look-back estimates how many of those current matches were published in the last N days, from current data: it does not replay past evaluations, predict notifications or count existing events.
- The answer is printed as the server sent it. A partial answer exits 0 (exit 9 belongs to `check`), with a note on stderr for each partial flag. `partial: true` means the rule's candidates passed the server's limit of 5,000: its `match_count` and empty `sample_cves` are not a count, and the rule may match many CVEs. Narrow the candidate set, for example with a selective AND condition or a watchlist restriction; adding a non-regex condition to an OR rule with a regex condition makes the rule invalid. `lookback.partial: true` means the look-back's counts are absent: narrow the rule or shorten the look-back. A partial whole-corpus answer can come with a complete look-back; the client refuses a complete whole-corpus answer beside a partial look-back, which the server does not produce (exit 1).
- The server runs at most two dry-runs at once, across all orgs and both routes, and limits each evaluation statement to ten seconds. A busy server (503 `dry_run_busy`) is waited for as a busy check is, within `--max-wait`, and exits 6 when the waiting runs out. A dry-run past the time limit (503 `dry_run_time_limit`) exits 7 at once: narrow the rule or the look-back. A saved rule that is not found (404) exits 8, and so do a saved rule that cannot be evaluated as it is stored (422) and a refused unsaved rule (422, such as a watchlist ID that is not one of the org's watchlists), with each error's location and message on stderr.
- Each request the org's rate limiter admits spends one token, `whoami` and each busy retry included.

## `check`

`check` reads components from `FILE`, or from stdin when `FILE` is `-` or absent, and checks them against the stored advisories. It sends batches of at most 500 items and 900 KiB one after another, splits a batch the server refuses for its candidate limit (in halves, as often as needed) or its time limit (once per branch of the splits), and prints one merged result. Only `not_affected` clears a version; the agent guide's verdict table says what each status means.

Input, chosen with `--input`:

- `purls` (the default): one package URL per line. Blank lines and lines starting with `#` are skipped, and so is one UTF-8 byte order mark at the start of the input. An input with no purl exits 2.
- `json`: `{"items": [...]}` or a bare array, each item in the endpoint's shape (`purl`; or `ecosystem`, `name` and `version`; or `cpe` with an optional `version`; and an optional `id`). The input is checked before anything is sent, and each of these exits 2 with its JSON path and byte offset: input that is not JSON, anything after the one JSON value, a top level that is neither an array nor an object, an object without an `items` array, any other top-level member (`$schema` and `epss_threshold` included: set the threshold with the flag), an empty list, an item that is not an object, a member name the item shape does not have (compared exactly, so `Purl` is refused), a member repeated in one item, and a member that is not a string. A member given as `null` is treated as absent. Whether an item is a valid component is the server's to decide: it answers an unreadable item with status `invalid`.
- `trivy`: a Trivy JSON report that lists every package: scan with `--list-all-pkgs`, which current versions of Trivy do by default. A report that lacks the packages of a language target, or of a target with vulnerabilities, exits 2, because a gate that passed on part of what was scanned would say nothing about the rest; so does a report with no package to check. The vulnerabilities in the report are not read: the check uses the stored advisories.
  - The advisories of Debian, Ubuntu and Alpine name source packages, so an installed package of theirs is checked as the source package and version the report gives for it: `libssl3` as `openssl`. Installed packages of one source are checked once.
  - An item's `id` is Trivy's ID of the package (`libssl3@3.0.11-1`), of the first one when several are checked as one item. An ID that holds an address, which can hold credentials, or that is longer than the server takes (128 characters) is not sent.
  - Packages without a package URL are left out, and so are system packages that Trivy marks as built by someone other than the distribution: from a third-party repository, or rebuilt by a vendor (RapidFort, Root.io or Seal Security). Ubuntu Pro's FIPS builds are left out as well: their fixes have numbers of their own, and the report does not say which FIPS stream a package is from. A distribution's advisories do not cover another builder's versions. Notes on stderr count and name them.
  - An npm alias is checked as the package it installs. A package whose lock file gives an address in place of a version (`https:`, `git+ssh:`, `file:`) is left out, with a note that does not show the address.
  - A report can have a target for the operating system and list no package of it, because the image has no package database or because the list is missing. The rest is checked, a note says so, and `full_inventory` is `null`.
  - A package URL of a type or release the server does not know, such as `rpm`, is sent and answered `invalid`. An image of Red Hat, SUSE or another `rpm` distribution therefore has only its language packages checked; with `--fail-on`, the note on undecided items counts the others.

`--epss-threshold X` sets the EPSS score, above 0 and at most 1, at or above which an affected advisory not in CISA KEV has priority `epss_high`; it is sent with every batch. `--fail-on kev_ransomware|kev|epss_high` exits 11 when an answered item's `priority` is that tier or higher. Only an `affected` item has a priority, so undecided items (status `invalid`, `cannot_evaluate` or `unresolved`) do not fail the gate, although nothing cleared them: with `--fail-on`, one note on stderr counts them by status, and `results[].status` on stdout says which they are. The note leaves out two more things the gate passes over: an item with `no_advisory_found`, which only says that no advisory matched, not that the component is safe; and, in an `affected` item, the advisories the check could not decide, which have no priority (`counts.cannot_evaluate` says how many). Either flag given with an empty value, as `--fail-on "$TIER"` with `TIER` unset expands, exits 2; so does an empty `--url`. Input that is not valid UTF-8 exits 2 with the offset of its first invalid byte, for every input form; input in UTF-16, which Windows PowerShell 5.1 writes with `>`, exits 2 with a message that says so.

A language package can have an advisory with `verdict` `cannot_evaluate` and `reason` `version_not_assessed`. The advisory warns that other versions went unchecked or may be affected, and its ranges leave the package's release line out. For example, check `pkg:pypi/django@3.2.25` as a package. CPE and distribution checks do not use this rule. If this is the only reason the item cannot be cleared, its status is `unresolved`. The advisory cannot trip `--fail-on` on its own, but it does match a watchlist item with this version. See `counts.cannot_evaluate_by_reason.version_not_assessed` for the count even when the list of advisories is truncated.

The output is the endpoint's response shape, merged over the batches, with every item's `index` its position in the input (for purls, among the purl lines; for a Trivy report, among the items checked, after entries are left out and merged; an item never sent keeps its position), plus:

- `unanswered`: each item no batch answered, as `{"index", "id", "sent", "cause"}`. `sent` says whether the item was in a request the client handed to its transport; that does not prove the server received it, since the connection can fail after that point. `cause` is `{"kind": "problem", "status", "type", "title", "detail", "request_id"}` for an API error, or `{"kind", "message"}` for a client-side one (`input` for an item too large to send, `undecodable`, `transport` and others). An unanswered item is never given a status.
- `input_coverage`: `{"entries_seen", "usable", "skipped", "submitted", "answered", "unanswered", "full_inventory"}`. `submitted` counts the answered items and the unanswered ones whose `sent` is true, so it counts items handed to the transport, not items the server is known to have received. `skipped` counts the entries of a Trivy report that are left out. `full_inventory` is `true` for a Trivy report whose targets all list packages; the client cannot tell that a scan was limited, by `--pkg-types` for example. It is `null` for `purls` and `json`: the client cannot know whether they list everything a host runs.

Examples, against `https://cvert.example.internal`:

```sh
export CVERT_URL=https://cvert.example.internal
export CVERT_API_KEY_FILE=$HOME/.config/cvert/key

# Components that are affected, with their highest priority.
printf 'pkg:npm/lodash@4.17.20\npkg:pypi/django@3.2.0\n' |
  cvert check | jq -c '.results[] | select(.status == "affected") | {index, component, priority}'

# Fail a pipeline when anything at KEV priority or higher is affected.
# The pipeline step fails with check's own exit code.
cvert check --fail-on kev inventory.txt > check.json

# The same for a container image, before it is released.
trivy image --format json --list-all-pkgs -o scan.json registry.example.internal/app:1.4 \
  && cvert check --input trivy --fail-on kev scan.json > check.json

# The gate passes over items the check did not decide. Fail on those too.
# A package of a distribution whose feed lists only fixes, such as Alpine or Red Hat, is never
# not_affected: with no fix missing it is unresolved, and this line fails on it.
jq -e '[.results[] | select(.status == "invalid" or .status == "cannot_evaluate" or .status == "unresolved")] == []' check.json

# JSON input with the caller's own IDs, and a stricter EPSS tier.
echo '{"items":[{"id":"web","ecosystem":"npm","name":"express","version":"4.17.0"}]}' |
  cvert check --input json --epss-threshold 0.5

# Items that got no answer, and why.
cvert check inventory.txt | jq -c '.unanswered[] | {index, cause}'
```

## `mcp`: tools for an agent host

`cvert mcp` is an MCP server for one agent host, such as Claude Code or Codex. The host starts it as a child process and speaks MCP over its standard input and output. The tools and their results are those of the MCP endpoint of `cvert-ops serve`, and each tool calls the REST API with the configured key. The server needs no MCP setting for it: `MCP_ENABLED` and `MCP_WRITE_TOOLS` belong to that endpoint, and `cvert mcp` ignores both.

### Setting up a host

Keep the key in a file that only you can read, and give the host the file's name, so the host's own configuration holds no key. Use absolute paths: a host may start the process in any directory and with few environment variables. Name every setting the process needs in the host's configuration, `HTTPS_PROXY` included when the server is reached through a proxy. The key is read once, at the start: after you replace it, reconnect the server in the host.

Claude Code:

```sh
claude mcp add cvert \
  -e CVERT_URL=https://cvert.example.internal \
  -e CVERT_API_KEY_FILE=/home/me/.config/cvert/key \
  -- /usr/local/bin/cvert mcp
```

Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.cvert]
command = "/usr/local/bin/cvert"
args = ["mcp"]
startup_timeout_sec = 15

[mcp_servers.cvert.env]
CVERT_URL = "https://cvert.example.internal"
CVERT_API_KEY_FILE = "/home/me/.config/cvert/key"
```

On Windows, write the key file in PowerShell with an encoding that adds no byte order mark. This asks for the key, so the key does not enter the command history:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.config\cvert" | Out-Null
Read-Host 'API key' | Set-Content -Encoding ascii "$env:USERPROFILE\.config\cvert\key"
```

A file that Windows PowerShell 5.1 writes with `>` (UTF-16) or with `-Encoding utf8` (UTF-8 with a byte order mark) is refused as a malformed key, exit 2. `icacls` followed by the file's path shows who can read it.

To try the configuration in a PowerShell window, set the variables for that window and run `whoami`:

```powershell
$env:CVERT_URL = 'https://cvert.example.internal'
$env:CVERT_API_KEY_FILE = "$env:USERPROFILE\.config\cvert\key"
C:\Tools\cvert.exe whoami
```

In the host's configuration, give the full Windows paths, written out: `cvert` expands no variable in them. JSON needs each backslash doubled; TOML takes them as they are between single quotes:

```json
{
  "mcpServers": {
    "cvert": {
      "command": "C:\\Tools\\cvert.exe",
      "args": ["mcp"],
      "env": {
        "CVERT_URL": "https://cvert.example.internal",
        "CVERT_API_KEY_FILE": "C:\\Users\\me\\.config\\cvert\\key"
      }
    }
  }
}
```

```toml
[mcp_servers.cvert]
command = 'C:\Tools\cvert.exe'
args = ["mcp"]
startup_timeout_sec = 15

[mcp_servers.cvert.env]
CVERT_URL = "https://cvert.example.internal"
CVERT_API_KEY_FILE = 'C:\Users\me\.config\cvert\key'
```

The JSON form is that of Claude Code's `.mcp.json`. `cvert mcp` has not been tested on Windows.

The process answers the host only after its startup `whoami`, which can take up to 5 seconds, so a host's startup timeout must be longer than that.

`--enable-write-tool NAME` offers a write tool, `add_watchlist_item` or `remove_watchlist_item`; repeat the flag for both. None is offered without it. In the examples above, the flag goes after `mcp`. `--output` and `--max-wait` do not apply and are refused.

### Which tools are offered

The process asks `whoami` once at startup, and offers the tools that the key's role and scope allow: a viewer key gets no write tool even when one is enabled, and a watch-scoped key gets no rule tool. In the `whoami` tool's result, `write_tools_offered` lists the write tools this process offers.

The offered tools are a snapshot from the moment the identity was established. REST rechecks key authentication, expiry and revocation, org suspension, and scope on every tool request. Org routes also check current membership and effective role. The global CVE routes have no membership or role check. `whoami` checks membership itself. Restart the process to rebuild the offered tool set after an authorization change.

When the server cannot be reached at startup (no connection, no answer in 5 seconds, a 429, a 5xx, or an answer cut off), the process says so on stderr and keeps running with no tools. A TLS certificate that cannot be verified is such a case, and the line names the cause; `cvert whoami` with the same settings shows the details. The CA file is read once, at the start: after you change `CVERT_CA_FILE` or that file, reconnect the server in the host. A tool call that meets such a certificate, at any time in the session, is a tool error of kind `transport` that names the same cause and says that the request was not sent; calls work again once the server shows a valid certificate. Until a `whoami` has succeeded, each request for the tool list and each tool call asks it again. While it fails, a tool call returns a tool error with the cause and a request for the tool list returns a JSON-RPC error, which names a certificate that cannot be verified as the cause. The first success makes every offered tool available and continues the same request. Nothing asks in the background: if a host shows no tools and does not ask again, reconnect the server in the host.

The process tells the host that the list changed with `notifications/tools/list_changed`. A client of an MCP revision before 2026-07-28 receives it directly; a client of 2026-07-28 receives it only through a `subscriptions/listen` request that asks for tool list changes.

### Requests and rate limit

The process sends one API request at a time, however many calls the host makes at once, in the order the requests become ready, which is not always the order of the calls. A call that waits to retry lets the others go on. Each request to an org route, and each `whoami`, spends one token of the org's rate limit, as the same REST request would. A `whoami` tool call that recovers the identity after an outage spends two: one for the identity and one for the tool.

### Writes without an answer

A write can take effect although the host never sees its answer: when a request's outcome is unknown (`write_outcome_unknown`), when the host cancels the call, and when the process ends with the call running. MCP lets a server leave a cancelled call without a response, so a host that cancels a write may be told nothing. List the watchlist's items before writing again; `docs/agents.md` (section 6) says how to compare them.

### Input and output

Each line of the input holds one JSON-RPC message in strict JSON, at most 1 MiB. A line that is not one valid MCP message (invalid JSON, a repeated member name, a batch, a cancellation that carries an ID, an oversized line) ends the session with exit 1, and nothing is sent for it. Arguments that a tool refuses do not end the session. A call that reuses the ID of a call still running gets no answer, and the process then exits 1 at the end of its input.

Stdout carries MCP messages only. A message that would hold the configured key is not written: the session ends with exit 1. A host never needs to send the key, and one that uses it as a method name or a request ID ends the session this way.

Stderr carries one JSON log record per call of an offered tool (the tool, the key's ID, a request ID, the outcome) and the diagnostics, which start with `cvert: mcp:`. A record that would hold a key setting's value is withheld. When nobody reads stderr, up to 256 records wait, later ones are dropped and counted, and calls continue; the number dropped and the reason for the session's end are written last. A host that does not want stderr can close its end of it: the records are lost and the session goes on.

### The end of the process

At the end of its input the process finishes the calls it has read, for up to 2 seconds, and exits 0 when each was answered. After that it cancels what still runs and exits 1; stopping can take up to 2 seconds more, and a stderr that nobody reads one more. A write that was queued or running can still take effect in that time. On SIGINT or SIGTERM it stops without the first wait and exits 1.

| Code | `cvert mcp` |
|---:|---|
| 0 | The input ended and every call the host had not cancelled was answered. |
| 1 | The session ended in another way (a signal, a line that is not a valid message, a stream that failed, a call without an answer), or the server's first answer is one this client cannot use. |
| 2 | Usage or configuration error. Nothing was sent. |
| 4 | The key was refused at startup (401). |
| 5 | Permission denied at startup (403); an organization's suspension is named. |
| 8 | The server rejected the startup `whoami` with another 4xx: check the server URL. |

A 401 or 403 after startup is a tool error, and the process keeps running.

When the host has closed its end of stdout, the next message cannot be written: the process exits 1, and a call running then gets no answer.

Limits of the platform: on Windows, a host that terminates the process ends it at once, with no diagnostic; and a write to a stdout that nobody reads is abandoned when the process ends, so its last line can be incomplete.

## Exit codes

`cvert mcp` uses some of these codes in its own way: see its table above.

| Code | Meaning |
|---:|---|
| 0 | Success, including a search that found nothing. `check` exits 0 whatever its items' statuses, unless `--fail-on` is given. With `--fail-on`, 0 means that no answered item reached the tier, not that every item was decided: undecided items (`invalid`, `cannot_evaluate`, `unresolved`) are counted in a note on stderr and do not change the code. |
| 1 | Unexpected failure: a network error, an answer the client cannot decode or that is over its size limit (for `events list`, with advice by the request's limit), a redirect, or output withheld because it held a key setting's value; for `check`, an answer the client refused (the merged output is still printed), or `--fail-on` unable to decide an item (its priority is a value the client does not know, or it is affected with no priority, or its status is a value the client does not know and it has no priority). |
| 2 | Usage, configuration or input error. Nothing was sent. |
| 3 | Not found: `cves get`, `cves sources` or `cves fix-status` got 404. |
| 4 | Authentication failed (401): the key is unknown, revoked or expired, or its creator is disabled. |
| 5 | Permission denied (403): the key's role or scope is too narrow, its creator has left the org, or the org is suspended (reported as suspension). |
| 6 | Rate limited (429 `rate_limited`), the check slot busy (503 `check_busy` on the check), or every dry-run slot busy (503 `dry_run_busy` on a dry-run), and the client stopped retrying: the wait would not fit in `--max-wait`, the attempt count ran out, or a rate limit came with no usable `Retry-After`. |
| 7 | Server error: any other 5xx, a dry-run past its time limit (`dry_run_time_limit`) included. |
| 8 | Request rejected: any other 4xx, a list cursor the server cannot use (`urn:cvert:error:invalid_cursor`), a saved rule's dry-run answered 404 and a rule input the server refuses (400, 413, 422) included. A problem with a status outside 400 to 599 is unclassified and exits 1. |
| 9 | `check`: some items were left unanswered after the splits; the merged output is printed, and stderr counts the unanswered items by cause (a problem's status, type and request ID; any other cause's kind). |
| 10 | `rules validate`: the rule is invalid (`valid: false`); the validation listing its errors is printed. |
| 11 | `check --fail-on`: an answered item's priority is that tier or higher; stderr says the tier and how many items reached it. |

For `check`, an operational failure decides first: a failure that stopped the run gives its own code (1 for a refused answer, otherwise 4 to 8), then unanswered items give 9, and only a run that answered every item reaches `--fail-on`. A tier reached gives 11 even when another item's priority is unknown. The exit-11 decision does not depend on `data_complete` or on how fresh the exploit data is.

## Retries and rate limits

Requests are sent one after another, never in parallel. On a 429 `rate_limited`, on a 503 `check_busy` from the check, and on a 503 `dry_run_busy` from a dry-run, the client waits for `Retry-After` (plus up to 500 ms for a busy check or dry-run) and tries again, at most five attempts for one request. `--max-wait` (default `2m`) is the total time one command may spend in those waits, `whoami` and every batch together; it does not bound the command's whole run time. `--max-wait 0` allows only a zero total wait on refusals: a refusal with a positive `Retry-After`, which is what the server sends, is returned at once; a typed 429 (`urn:cvert:error:rate_limited`) with a valid `Retry-After: 0` is still retried, within the attempt bound; and a busy check's or dry-run's jitter counts toward the total, so a busy check or dry-run normally cannot be retried. Pacing (below) still applies under `--max-wait 0`. A rate limit with no usable `Retry-After` is returned at once whatever the budget; a busy check or dry-run with none waits one second (plus the jitter) and tries again while the budget allows. A connection failure before any response is retried once, and only when it is a recognised transient one (a refused, reset or aborted connection, a connection closed before the answer, or a temporary DNS failure, which may itself report a timeout); a TLS verification failure, or any other timeout, is not retried. A watchlist item add (POST) or remove (DELETE) is never sent again after a connection failure: a repeated add could follow one that committed, and a repeated remove answers 404 for an item the first attempt removed. Either watchlist replace (PUT) is retried under the rule above.

Every org-scoped command (`check`, `events list`, the `watchlists` commands and the `rules` commands) paces its requests to leave room in the org's rate limit for the web UI and other keys. The rate comes from the `whoami` that the command makes first (`org.rate_limit.requests_per_minute` and `burst`). The client counts the requests it hands to its transport in this command, `whoami` and every retry included: half the burst, rounded up, goes at once, and after that consecutive requests start at least 120 seconds / `requests_per_minute` apart, half the org's rate (2 seconds on the free tier of 60 a minute). The `whoami` attempts are counted, but until `whoami` succeeds the rate is not known, so they run under the ordinary retry rules only: at 6 a minute with a burst of 1, a `whoami` connection failure is retried at once although the interval is 20 seconds. The first request after `whoami` then waits only for the spacing still outstanding since the last send: time spent waiting for an answer or in a retry wait counts toward the spacing, so a `whoami` that took 20 seconds to answer leaves that request no wait at all. Idle time gives no credit for a later burst. On the free tier, with every answer instant and successful, the first six requests of a `check`, `whoami` included, start at 0, 0, 0, 0, 0 and 2 seconds. A short command can be slowed too: at a burst of 1 or 2 the first request after `whoami` waits, and at one request a minute the interval is two minutes. An unlimited rate (`requests_per_minute` is -1) is not paced, and the `cves` commands are never paced: the server limits them by a bucket of their own, of the same size, that every key of the org shares and that takes nothing from org-scoped requests. On the free tier `cves search --all` reads ten pages at once and then about one a second through short waits on refusals, so the 100 pages of a 10,000-item walk take about 90 seconds and spend at most that much of `--max-wait`; if other keys of the org read CVEs at the same time, the walk can stop with exit 6, and prints the pages read and the cursor to continue from. Pacing waits come before each request's 60-second timeout starts and do not spend `--max-wait`, which bounds only waits on refusals. Pacing waits have no total bound. At one request a minute, with a burst of one, fast successful responses and no retries, the 60th batch starts about two hours after `whoami`. A caller that needs a hard limit on the run time sets it with its job's own timeout. Pacing is per command: it keeps no state between commands and cannot guarantee admission while other callers spend the same org's bucket, so a refusal can still happen and is handled as above.
