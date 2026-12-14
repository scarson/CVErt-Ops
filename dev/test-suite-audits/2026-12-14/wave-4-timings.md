# Wave 4: package checks on `dev` after the helper adoptions and the CI workflow change

> **Campaign:** test-suite audit of 2026-12-14. Rules: `CAMPAIGN.md` in this directory (section 10: after each wave of merges the affected packages run on `dev`, one at a time).
> **Run by:** the orchestrator on 2026-12-14 with `test-targeted go --whole-package`, one `go test` process at a time, no `-race`, on a detached checkout of `dev` at `cac4bbbe`, from 11:30:41 to 11:33:26 UTC.
> **Logs:** `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-4\` (labels `wave4-<package>`). Earlier waves: `wave-1-timings.md`, `wave-2-timings.md`, `wave-3-timings.md`.

These are pass/fail checks. Each package ran once, so the wall times are observations on a shared host and not measurements (`wave-3-timings.md` has the repeated timing runs).

## What wave 4 contains

Fix PRs merged since the wave 3 checkout (`2a6953e4`), by package:

| Package | PRs |
|---|---|
| `internal/testutil` | #413 (store-level setup helpers on `TestDB`), #418 (mock identity provider options and a Google preset), #420 (exported fixture client), #427 (container tests count only the daemon's not-found error as removal) |
| `internal/store` | #417 (one more setup error checked), #429 (100 membership and 17 alert-rule setup calls through the shared helpers) |
| `internal/api` | #416 (three lockout tests on the real store), #426 (`groups_test.go` on the shared request helper and builder; the lockout fail-open test asserts its log record), #430 (Google sign-in tests on the shared mock) |
| `internal/merge` | #424 (six OSV advisory orders in one database, as named subtests) |
| `cmd/cvert-ops` | #415 (the migrate-command test asserts its two log records) |
| CI workflow, no package | #423 (one standalone `go vet`, a 10-minute test timeout, pinned `govulncheck`) |

The checkout also contains another session's PR #419 (an MCP endpoint, off by default), which adds three test files to `internal/api` and a new package `internal/mcpserver`. `internal/mcpserver` was not run here; CI ran it on that PR.

## Result: every package passes

| Package | Result | Cases | Skips | Wall | Slot wait |
|---|---|---:|---:|---:|---:|
| `internal/testutil` | PASS | 100 | 0 | 41.00 s | 0 |
| `internal/merge` | PASS | 357 | 0 | 20.82 s | 0 |
| `cmd/cvert-ops` | PASS | 85 | 0 | 11.91 s | 0 |
| `internal/store` | PASS | 774 | 0 | 30.37 s | 0 |
| `internal/api` | PASS | 2,218 | 1 | 53.07 s | 0 |

The one skip in `internal/api` is `TestCheckIntegration_TargetedPatches/Mixed_snapshot`, as in every earlier wave.

Other load on the host during the window: the fan-out session announced a whole-package run of `internal/notify` of about a minute. Both database slots were free just before the runs started, and no run waited for a slot.

## Case counts against wave 3

| Package | Wave 3 | Wave 4 | Accounted for by |
|---|---:|---:|---|
| `internal/testutil` | 78 | 100 | tests added with the helpers, the mock options, the fixture client and the removal classifier |
| `internal/merge` | 351 | 357 | the six named subtests of PR #424 |
| `internal/store` | 774 | 774 | case set identical by name and status (`diff-cases` SAME against the last wave 3 run) |
| `internal/api` | 2,171 | 2,218 | 46 cases of PR #419's three MCP tests, and one new test, `TestProblemTypesMatchClient`, all from other sessions' work; no campaign PR in this wave added or removed an `internal/api` case |

## A subtest whose name changes from run to run

The comparison of the `internal/api` case sets reported one case removed and one added that are the same subtest: `TestListRoutes_LimitPagesAtRequestedSize` names its subtests by request path (`internal/api/list_contract_test.go:246`), and one path contains the watchlist's generated ID. Two wave 3 runs of identical code differ by exactly this case, and it is the only one in `internal/api`; `internal/alert` has none. The effect is that a whole-package case comparison reports a difference on unchanged code. PR #437 (merged at 11:49 UTC) names the three subtests by route, with `{id}` in place of the generated ID: two runs before it compare as different and two runs after it as the same, and its review found no other generated subtest name in `internal/api`.

## Still to run

`internal/alert`, `internal/notify` and the feed packages had no campaign change in this wave. The full suite runs once at the end of the campaign.

Full suite: not run since `36c52358`.
