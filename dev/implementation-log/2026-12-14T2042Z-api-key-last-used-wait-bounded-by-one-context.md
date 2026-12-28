# API-key last-used wait bounded by one context

## What was built

| Item | Description |
|---|---|
| `internal/api/middleware_auth_test.go`, `TestRequireAuthenticated_APIKey_Valid` | One 5 s context bounds the whole post-request wait. Every read of `last_used_at` runs under it, and the pause between reads waits on a 20 ms ticker or the context's end. A read that the context ends fails with the wait's own message, `last_used_at still NULL 5s after an authenticated request (<error>)`. The pre-request read has a separate 5 s context. Errors and missing rows still fail at once. |

## Key decisions

- **Found by** Astra's PR review of #468 (turn 27). Each read created its own 5 s timeout, and the deadline was checked only after a read returned NULL. A read that started just before the deadline could run almost 5 s more, and a set value returned after the deadline was accepted. The wait was therefore not bounded to the 5 s the plan states.

## Quality checks

- **Green** (`api-u6f-lastused-green-2`): `STATUS: PASS`.
- **Break** (`api-u6f-break-lastused-2`, the async update block in `middleware_auth.go:154-157` removed): `middleware_auth_test.go:243: last_used_at still NULL 5s after an authenticated request (begin org tx: timeout: context already done: context deadline exceeded)`. This is the only failure. The test took 9.32 s: about 4 s of database start plus the 5 s wait. Restored with `git checkout -- internal/api/middleware_auth.go`.
- **Race** (`api-u6f-lastused-race3`, `--count 3 --race`): 3 passes; no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
