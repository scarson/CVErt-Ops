# Guard problemMessage against a malformed 422 body

**Branch:** `claude/test-audit-web-dialog` (PR 363, watchlist dialog validation messages)

## What changed

- `web/src/lib/api/problems.ts`: `problemMessage` reads `errors` only when it is an array, and keeps only entries that are objects with a non-empty string `message`. Before, it trusted the `ErrorModel` type, so `errors: {}` or `errors: [null]` threw inside the helper and the dialogs showed their network-error text instead.
- `web/src/lib/api/__tests__/problems.test.ts`: five cases, a 422 whose `errors` is an object, a string, `[null]`, or holds a numeric message (each gives the detail), and a 422 that mixes `null` with a well-formed entry (gives the well-formed message).

## Why

Astra's third review of the helper (read-only, commit `e34531ec`) found it: `openapi-fetch` passes the parsed JSON through without validating it against the schema, so the type assertion gave no runtime guarantee. The Go handlers produce well-formed entries today (`internal/api/contract.go`), so this is a robustness fix, not a reproduced user-facing failure.

## Checks

- Red first: the five cases failed against the unguarded helper (5 of 13, run log `20261214T082550Z-web-helper-malformed-red`).
- Helper and both dialog specs: 41/41 (`20261214T082604Z-web-helper-malformed-green`).
- Whole web suite: 694/694 (`20261214T082635Z-web-helper-malformed-full`; 689 before plus the 5 cases). type-check and lint clean.
