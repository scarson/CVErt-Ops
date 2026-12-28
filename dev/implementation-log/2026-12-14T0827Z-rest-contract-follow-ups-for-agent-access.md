# REST contract follow-ups for agent access

> **Date:** 2026-12-14
> **Commits:** `d77c91d1`..`b18e34f7` on `fix/agent-contract-follow-ups`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, section 9 (assessment findings and the slice that takes each)

## What was built

| Feature | Files | Description |
|---|---|---|
| Foreign item fields refused | `internal/api/watchlists.go` | A watchlist item carrying a field of another item type (a `package_name` on a cve item) answers 422 at that field, on the single add (`body.<field>`) and on each replace item (`body.items[i].<field>`) |
| Search date errors | `internal/api/cves.go` | Invalid `date_from` / `date_to` answer 422 at `query.date_from` / `query.date_to`, naming the two accepted forms, instead of 400 |
| Hexadecimal scores refused | `internal/api/cves.go` | The CVSS and EPSS filters refuse `0x1p-2` and other hex floats with 422 at the parameter |
| Push ingest charge | `internal/api/ingest.go`, `org_ratelimit.go`, `middleware_tier.go`, `whoami.go` | A batch larger than the org's burst answers 422 at `body.patches`; any other refusal of the per-patch charge answers 429 `rate_limited` with a Retry-After for the whole batch sent again |
| Item list of a dead watchlist | `internal/api/watchlists.go` | Listing the items of a missing or deleted watchlist answers 404 |
| Typed cursor refusals | `watchlists.go`, `alert_rules.go`, `cves.go` | The watchlist, item, rule and CVE search lists send `urn:cvert:error:invalid_cursor` |
| Malformed query strings | `internal/api/middleware_malformed_query.go`, `server.go` | One middleware on the `/api/v1` router answers 400 when `url.ParseQuery` fails; the alert lists' own parse is removed |
| `limit` on three lists | `contract.go`, `watchlists.go`, `alert_rules.go` | Optional `limit` (1 to 20, 50, 20; default the maximum) on the watchlist, item and rule lists, 422 at `query.limit` |
| Spec formats and enums | `alert_events.go`, `alert_rules.go`, `watchlists.go`, `cves.go`, `openapi_spec.go` | `format: uuid` on list entry IDs, `format: date-time` on RFC 3339 timestamps and `since`, enums for rule `status`, `logic` and DSL error `severity` |
| Test gaps | `internal/store/watchlist_test.go` and four other test files | `mustAddWatchlistItem` fails on a nil item; an API test covers an add whose watchlist is soft-deleted while it waits on `LockWatchlist` |

## Key implementation decisions

- **Retry-After for the whole batch, read without spending** — the limiter's `AllowN` takes the tokens to spend and the tokens to wait for. A refusal reads `TokensAt` at later whole seconds, as the one-token wait already did, so the wait is for N tokens (the retry pays the middleware's token again) and the refusal spends nothing. A need above the burst would never be met, so the handler refuses such a batch with 422 before asking.
- **404 check only on an empty item page** — the item list query joins on a live watchlist, so a non-empty page proves it exists; only an empty page costs the extra `ValidateWatchlistsOwnership` read.
- **`limit` refusals are 422, unlike the older lists' 400** — the brief asked for 422 at `query.limit`, as CVE search answers through huma. The shared `parseLimitParam` answers 400 and is used by other lists, so a separate `parsePageLimit` serves the three lists. A repeated `limit` is refused; an empty one counts as absent.
- **A null foreign field counts as absent; an empty string does not** — a JSON null decodes to a nil pointer, which carries no value to drop.

## Gotchas discovered

- **Free-tier limits in multi-request tests** — the paging test creates 20 rules and a few dozen requests, past the free tier's 5 rules and burst of 10; it sets the org to enterprise before the first org request caches the tier.
- **Mixed line endings in test files** — some store test files are CRLF in the working tree and some LF after formatter rewrites; byte-level edit scripts must match the file's line ending.

## Quality checks

- **go build / go vet** (`./internal/api/`, `./internal/store/`): clean
- **golangci-lint** (`--allow-parallel-runners ./internal/api/... ./internal/store/...`): 0 issues
- **Tests:** new and changed tests run by name only (database-free tests per item; one database-backed api invocation of six tests; one store test for the helper); spec and inventory guards pass. The full suite was not run.
