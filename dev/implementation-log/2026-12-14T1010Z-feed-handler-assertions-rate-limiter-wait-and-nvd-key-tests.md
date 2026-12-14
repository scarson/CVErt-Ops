# Feed tests: handlers that do not call FailNow; tests for the rate-limiter waits and the NVD key

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, unit U-feed-2: SD-58 and the `generic/index_test.go` part of SD-60, plus two follow-ups from the orchestrator's review of PR #375. Plan: `dev/plans/2026-12-14-feed-generic-asserts-limiter-wait-plan.md`. Commits `04222624`, `57a0430d`, `7f410688` and `24c0d5a3` on branch `claude/feed-generic-asserts-limiter-wait`.

## What was built

| Change | Files | Description |
|---|---|---|
| Handler assertions (SD-58) | `internal/feed/generic/adapter_test.go` | The five `httptest` handlers that called `t.Fatalf` now call `t.Errorf`, answer with `http.Error`, and return. `FailNow` from a handler goroutine ends only that goroutine, so the client saw a dropped connection. |
| `require` for setup checks (SD-58) | `generic/config_test.go`, `generic/csaf_walk_test.go` | Four `os.WriteFile` checks use `require.NoError`; the walk helper's `t.Fatal` is `require.FailNow`, as the rest of each file does. |
| Parallel parser tests (SD-60) | `generic/index_test.go` | `t.Parallel()` in the 12 tests. |
| Rate-limiter waits | `redhat`, `msrc`, `ghsa` `adapter_test.go` | One test per `rateLimiter.Wait` call site (five). A limiter that refuses at once must stop `Fetch` before the request it guards: `rate.NewLimiter(0, 0)` refuses the first `Wait`; `rate.NewLimiter(0, 1)` with a context deadline grants one and refuses the next (`golang.org/x/time/rate` v0.16.0, `rate.go:259-277,405-408`; without a deadline the second `Wait` blocks forever). Each test counts the fixture server's requests. The Red Hat and MSRC detail tests list two entries and grant two tokens, so a single wait for all detail requests also fails them (`24c0d5a3`, from the Astra PR review). |
| NVD key on the wire | `internal/feed/epss/golden_test.go` | The `seedNVDForEPSS` fixture server rejects a request with an `apiKey` header, and `TestWithoutNVDAPIKey_DropsTheHeader` sends a synthetic key through the transport, so the stripping is tested whether or not `NVD_API_KEY` is set. The testutil fixture client that also strips it is unexported, so the local `withoutNVDAPIKey` stays. |

No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`.

- Case sets (`diff-cases`, before vs after): `generic` SAME (145 cases; `TestLive_PresetsAgainstVendors` skips in both, as it does without network opt-in); `redhat` +2, `msrc` +2, `ghsa` +1, `epss` +1, the new tests only; nothing removed or changed.
- Loop rows without `t.Run` in changed tests, unchanged: the CSV, ROLIE and RSS limit loops in `generic/index_test.go`.
- Break tests, each restored with `git checkout --`:
  - Each of the five `Wait` blocks deleted in turn (`redhat/adapter.go:399`, `:453`, `msrc/adapter.go:314`, `:378`, `ghsa/adapter.go:118`): the site's test fails, for example `ghsa adapter_test.go:976: server received 1 requests, want 0`; with the two-entry fixtures, deleting the detail `Wait` gives `redhat adapter_test.go:1319: server received 3 requests, want 2 (the list page and the first detail)`, and the MSRC document test fails the same way.
  - The detail `Wait` moved out of the loop to before it (`redhat/adapter.go:452-455`, `msrc/adapter.go:377-380`): `server received 3 requests, want 2` for both.
  - `withoutNVDAPIKey` without its `Header.Del`: `golden_test.go:323: server received 1 apiKey header values, want 0`.
  - The golden client without the wrapper, run with `NVD_API_KEY=would-leak-if-sent`: `golden_test.go:180: fixture request carried an NVD apiKey header`. Restored, `TestApply_GoldenFiles` passes with and without the variable.
- `--race --count 3`: PASS for the five sets, and again for `redhat`, `msrc` and `epss` after `24c0d5a3`.
- `golangci-lint run --allow-parallel-runners` on the five packages: 0 issues.
- Astra PR review (turn 13): no blocking findings; the detail tests now cover each detail wait, the handler wording and the `nolint` reasons are corrected.
- Astra plan review (turn 12): corrections applied (the transport unit test, committing before the Phase 4 break tests, the second-request fixture conditions, named after runs, the loop rows).

## Gotchas

- `rate.NewLimiter(0, 1)` refuses a second `Wait` at once only when the context has a deadline; with `context.Background()` it blocks forever.
- A check on the fixture server that a credential header is absent sees the header only when the credential is in the environment; test the stripping transport with a synthetic header.
- Deviation: the before runs of `generic`, `redhat`, `msrc` and `ghsa` used `--whole-package` without the orchestrator asking; the after runs name every test.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
