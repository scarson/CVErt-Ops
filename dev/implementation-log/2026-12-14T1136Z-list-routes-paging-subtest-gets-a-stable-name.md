# List routes paging subtest gets a stable name

## What was built

| Item | Description |
|---|---|
| `internal/api/list_contract_test.go`, `TestListRoutes_LimitPagesAtRequestedSize` | Each subtest is named by its route, with the generated watchlist ID replaced by `{id}`: `/watchlists`, `/watchlists/{id}/items`, `/alert-rules`. The requested paths and every assertion are unchanged. Before, the items subtest was named by its request path, which contains the watchlist's UUID, so its name changed on every run. |

## Key decisions

- **Found by** the orchestrator's wave 4 package check. Two whole-package runs of identical code (wave 3 logs api-3 and api-4) differed by exactly this one removed and one added case. A whole-package case comparison therefore reported DIFFERENT on unchanged code, and any tool that tracks tests by name split this test's history. It is the only case in `internal/api` whose name varies.
- The two other subtests keep their names (`/watchlists`, `/alert-rules`), so their history is unchanged.

## Quality checks

- **Red** (base `cac4bbbe`, two runs, labels `api-subname-before-1` and `-2`): `STATUS: PASS`, `CASES: 4` each. `diff-cases` gave `STATUS: DIFFERENT`: one removed case (`…//watchlists/22a0d12c-5b49-499b-a53e-1843a80ae71b/items`) and one added (`…//watchlists/b186ffd5-eb78-4a75-9d45-61c08df61973/items`).
- **Green** (two runs, labels `api-subname-after-1` and `-2`): `STATUS: PASS`, `CASES: 4 (pass 4, fail 0, skip 0)` each; `diff-cases` `STATUS: SAME`.
- **Base against after:** only the items subtest's name changed, to `…//watchlists/{id}/items`; 0 status changes.
- `go vet ./internal/api/`: clean. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
