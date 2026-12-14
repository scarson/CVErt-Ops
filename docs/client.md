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

Still to come, and not present in this build: `events list`, `rules list`, `rules validate`, `rules dry-run`, the `watchlists` commands, `check --input trivy`, and `cvert mcp`, the stdio MCP server. The design that lists them is `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` (section 5: commands, output, exit codes, retries); its decisions and the order of delivery are in `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`.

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

`cvert --version` prints the client's version: the `VERSION` build argument for the image, otherwise the version Go records in the build (a module version for `go install`, the commit for a build in a checkout), otherwise `dev`. Neither compose file passes `VERSION`, so an image they build reports `dev` for both binaries. `cvert whoami` shows the server's version in `server.version`; compare the two when a client and a server may come from different commits.

## Configuration

| Setting | Source | Rules |
|---|---|---|
| Server URL | `CVERT_URL`, or `--url` (the flag wins) | The base URL, such as `https://cvert.example.internal`. A path prefix is kept and `/api/v1` is appended once. A URL with userinfo, a query string or a fragment is refused. Plain `http://` is allowed only to a literal loopback IP address, such as `http://127.0.0.1:8080` or `http://[::1]:8080`; `http://localhost` is refused, because that name can resolve to another address and the key would then cross the network in clear text. Remote use needs a TLS-terminating proxy, such as the production compose stack's Caddy. |
| API key | `CVERT_API_KEY`, or `CVERT_API_KEY_FILE` naming a file that holds it | Exactly one of the two. A file's content is trimmed of surrounding whitespace. The key must be `cvo_` and 64 lower-case hex characters. No flag takes the key, so it never appears in a command line or shell history. A diagnostic about either setting, a malformed key included, names the variable the key came from and never its value, the file's path or the file's content. |
| Private CA | `CVERT_CA_FILE` | Optional. A PEM file whose certificates are trusted in addition to the system roots, for a server behind a proxy with a certificate from a private CA. |

Every configuration error exits 2 and sends nothing. The `cves` commands need no org. `check` asks `whoami` once for the key's org, and needs a key that belongs to one.

The client sends the key as `Authorization: Bearer`, keeps no cookies, follows no redirect (a redirect is an error), and sends `User-Agent: cvert/<version>`. Each request has 60 seconds. It never logs a request body or the key, and it never writes the key to stdout or stderr: if any text it is about to write holds the value of `CVERT_API_KEY`, the value of `CVERT_API_KEY_FILE` or the content of that file (each as given, trimmed, and line by line trimmed, each form when it is at least 8 bytes long, whether or not it is a valid key), that text is withheld, a fixed message says so, and the command exits 1 whatever its exit code would have been. The check finds these values written literally, as Go's `%q` quoting prints them, and, on stdout, in a JSON string with escapes; other encodings of the key, such as base64, are not detected.

## Output

`--output json`, the default, prints the server's response body unchanged, followed by a newline, for `whoami` and the `cves` commands; `cves search` prints the server's `{items, next_cursor}` envelope unchanged. `check` prints the merged result of its batches (below).

`--output table` prints fixed columns for a person. It is not a stable interface: scripts use JSON. Every control character in a cell is shown as `?`.

| Command | Columns |
|---|---|
| `cves search` | CVE, severity, CVSS v3, EPSS, KEV, modified |
| `cves get` | One row per affected range: ecosystem or CPE, package or product, introduced, fixed (the exclusive upper bound), last affected (the inclusive upper bound, a version that is still affected) |
| `check` | One row per listed advisory: index, component, status, advisory, verdict, priority, fixed version. An answered item that lists no advisory, and an unanswered item, each get a row of their own. |

`whoami`, `cves sources` and `cves fix-status` print JSON whatever `--output` says, with a note on stderr.

Errors go to stderr as one line, `cvert: <message>`, followed for an API error by the problem's `type`, `title`, `detail`, each error's location and message, `retry-after` when the server sent one, and the `request-id`. Nothing but the result goes to stdout. An enum value the client does not know is kept in the output as received and named in a note on stderr.

### `cves search`

Filters mirror the endpoint's: `--q`, `--severity` (repeat it, or separate values with commas), `--date-from`, `--date-to`, `--cwe`, `--ecosystem`, `--package` (needs `--ecosystem`), `--kev`, `--kev-ransomware`, `--kev-added-since`, `--exploit`, `--cvss-min`, `--cvss-max`, `--epss-min`, `--epss-max`, `--limit` (at most 100), `--cursor`. The boolean filters send `true`, or `false` when given as `--kev=false`.

`--cursor` continues from a `next_cursor` printed earlier. `--all` follows `next_cursor` and prints one envelope, `{"items": [...], "next_cursor": ...}`, holding every item and the cursor to continue from. With `--output table`, the table goes to stdout and one note on stderr gives the cursor to continue from, and says when `--all` stopped at its limit with more to read:

- It stops after 10,000 items. When more could follow, it adds `"truncated": true`; a walk that ends with no cursor is complete, even at exactly 10,000 items. Each page asks only for what is left of the 10,000, so the printed cursor never skips an item.
- An empty page ends the walk, and the cursor it carried is printed.
- When a page fails part-way, the items gathered so far are printed with the last cursor the server gave, and the command exits with that failure's code. A failure of the first page prints nothing to stdout.
- `--limit` cannot be used with `--all`, which chooses the page size itself.

Results are ordered by modification time, newest first, so a CVE modified while `--all` walks the pages moves above the walk and is missed. A script that needs every change polls with `--date-from` and an overlap.

## `check`

`check` reads components from `FILE`, or from stdin when `FILE` is `-` or absent, and checks them against the stored advisories. It sends batches of at most 500 items and 900 KiB one after another, splits a batch the server refuses for its candidate limit (in halves, as often as needed) or its time limit (once per branch of the splits), and prints one merged result. Only `not_affected` clears a version; the agent guide's verdict table says what each status means.

Input, chosen with `--input`:

- `purls` (the default): one package URL per line. Blank lines and lines starting with `#` are skipped. An input with no purl exits 2.
- `json`: `{"items": [...]}` or a bare array, each item in the endpoint's shape (`purl`; or `ecosystem`, `name` and `version`; or `cpe` with an optional `version`; and an optional `id`). The input is checked before anything is sent, and each of these exits 2 with its JSON path and byte offset: input that is not JSON, anything after the one JSON value, a top level that is neither an array nor an object, an object without an `items` array, any other top-level member (`$schema` and `epss_threshold` included: set the threshold with the flag), an empty list, an item that is not an object, a member name the item shape does not have (compared exactly, so `Purl` is refused), a member repeated in one item, and a member that is not a string. A member given as `null` is treated as absent. Whether an item is a valid component is the server's to decide: it answers an unreadable item with status `invalid`.

`--epss-threshold X` sets the EPSS score, above 0 and at most 1, at or above which an affected advisory not in CISA KEV has priority `epss_high`; it is sent with every batch. `--fail-on kev_ransomware|kev|epss_high` exits 11 when an answered item's `priority` is that tier or higher. Either flag given with an empty value, as `--fail-on "$TIER"` with `TIER` unset expands, exits 2; so does an empty `--url`. Input that is not valid UTF-8 exits 2 with the offset of its first invalid byte, for both input forms.

The output is the endpoint's response shape, merged over the batches, with every item's `index` its position in the input (for purls, among the purl lines; an item never sent keeps its position), plus:

- `unanswered`: each item no batch answered, as `{"index", "id", "sent", "cause"}`. `sent` says whether the item was in a request the client handed to its transport; that does not prove the server received it, since the connection can fail after that point. `cause` is `{"kind": "problem", "status", "type", "title", "detail", "request_id"}` for an API error, or `{"kind", "message"}` for a client-side one (`input` for an item too large to send, `undecodable`, `transport` and others). An unanswered item is never given a status.
- `input_coverage`: `{"entries_seen", "usable", "skipped", "submitted", "answered", "unanswered", "full_inventory"}`. `submitted` counts the answered items and the unanswered ones whose `sent` is true, so it counts items handed to the transport, not items the server is known to have received. `full_inventory` is `null` for these inputs: the client cannot know whether they list everything a host runs.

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

# JSON input with the caller's own IDs, and a stricter EPSS tier.
echo '{"items":[{"id":"web","ecosystem":"npm","name":"express","version":"4.17.0"}]}' |
  cvert check --input json --epss-threshold 0.5

# Items that got no answer, and why.
cvert check inventory.txt | jq -c '.unanswered[] | {index, cause}'
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success, including a search that found nothing. `check` exits 0 whatever its items' statuses, unless `--fail-on` is given. |
| 1 | Unexpected failure: a network error, an answer the client cannot decode or that is over its size limit, a redirect; for `check`, an answer the client refused (the merged output is still printed), or `--fail-on` unable to decide an item (its priority is a value the client does not know, or it is affected with no priority, or its status is a value the client does not know and it has no priority). |
| 2 | Usage, configuration or input error. Nothing was sent. |
| 3 | Not found: `cves get`, `cves sources` or `cves fix-status` got 404. |
| 4 | Authentication failed (401): the key is unknown, revoked or expired, or its creator is disabled. |
| 5 | Permission denied (403): the key's role or scope is too narrow, its creator has left the org, or the org is suspended (reported as suspension). |
| 6 | Rate limited (429 `rate_limited`), or the check slot busy (503 `check_busy`), and the client stopped retrying: the wait would not fit in `--max-wait`, the attempt count ran out, or a rate limit came with no usable `Retry-After`. |
| 7 | Server error: any other 5xx. |
| 8 | Request rejected: any other 4xx. A problem with a status outside 400 to 599 is unclassified and exits 1. |
| 9 | `check`: some items were left unanswered after the splits; the merged output is printed, and stderr counts the unanswered items by cause (a problem's status, type and request ID; any other cause's kind). |
| 10 | Rule invalid; `rules validate` is not in this build. |
| 11 | `check --fail-on`: an answered item's priority is that tier or higher; stderr says the tier and how many items reached it. |

For `check`, an operational failure decides first: a failure that stopped the run gives its own code (1 for a refused answer, otherwise 4 to 8), then unanswered items give 9, and only a run that answered every item reaches `--fail-on`. A tier reached gives 11 even when another item's priority is unknown. The exit-11 decision does not depend on `data_complete` or on how fresh the exploit data is.

## Retries and rate limits

Requests are sent one after another, never in parallel. On a 429 `rate_limited`, and on a 503 `check_busy` from the check, the client waits for `Retry-After` (plus up to 500 ms for a busy check) and tries again, at most five attempts for one request. `--max-wait` (default `2m`) is the total time one command may spend in those waits, `whoami` and every batch together; it does not bound the command's whole run time. `--max-wait 0` allows only a zero total wait on refusals: a refusal with a positive `Retry-After`, which is what the server sends, is returned at once; a typed 429 (`urn:cvert:error:rate_limited`) with a valid `Retry-After: 0` is still retried, within the attempt bound; and a busy check's jitter counts toward the total, so a busy check normally cannot be retried. Pacing (below) still applies under `--max-wait 0`. A rate limit with no usable `Retry-After` is returned at once whatever the budget; a busy check with none waits one second (plus the jitter) and tries again while the budget allows. A connection failure before any response is retried once, and only when it is a recognised transient one (a refused, reset or aborted connection, a connection closed before the answer, or a temporary DNS failure, which may itself report a timeout); a TLS verification failure, or any other timeout, is not retried.

`check` paces its requests to leave room in the org's rate limit for the web UI and other keys. The rate comes from the `whoami` that `check` makes first (`org.rate_limit.requests_per_minute` and `burst`). The client counts the requests it hands to its transport in this command, `whoami` and every retry included: half the burst, rounded up, goes at once, and after that consecutive requests start at least 120 seconds / `requests_per_minute` apart, half the org's rate (2 seconds on the free tier of 60 a minute). The `whoami` attempts are counted, but until `whoami` succeeds the rate is not known, so they run under the ordinary retry rules only: at 6 a minute with a burst of 1, a `whoami` connection failure is retried at once although the interval is 20 seconds. The first check then waits only for the spacing still outstanding since the last send: time spent waiting for an answer or in a retry wait counts toward the spacing, so a `whoami` that took 20 seconds to answer leaves the first check no wait at all. Idle time gives no credit for a later burst. On the free tier, with every answer instant and successful, the first six requests of a `check`, `whoami` included, start at 0, 0, 0, 0, 0 and 2 seconds. A short command can be slowed too: at a burst of 1 or 2 the first check request waits after `whoami`, and at one request a minute the interval is two minutes. A rate of zero or less is not paced, and the `cves` commands, which are outside the org limiter, are never paced. Pacing waits come before each request's 60-second timeout starts and do not spend `--max-wait`, which bounds only waits on refusals. Pacing waits have no total bound: at one request a minute, a `check` of 60 batches after `whoami` takes about two hours of pacing alone. A caller that needs a hard limit on the run time sets it with its job's own timeout. Pacing is per command: it keeps no state between commands and cannot guarantee admission while other callers spend the same org's bucket, so a refusal can still happen and is handled as above.
