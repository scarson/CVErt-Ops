# cvert CLI pacing

> **Date:** 2026-12-14
> **Commits:** `e707cb96`..`be84362c` on `feat/cli-pacing`
> **Plan:** brief `docs/handoffs/2026-12-14-agent-access/cli-pacing-brief.md`; delivery plan `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (section 5, the "CLI pacing" row); design `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` section 5.5

## What was built

| Feature | Files | Description |
|---|---|---|
| Wrapper pacer | `internal/apiclient/execution.go`, `request.go` | Optional `Policy.OrgPacer` (`Delay(now)`, `Sent(now)`), used only for operations whose `OrgRateLimited()` holds. The wait runs in `(*Client).do` before `attemptOnce` starts the 60-second timeout, spends no retry budget, ends with the execution's context, and is followed by a context check. `(*sendRecorder).Do` records the send just before `RoundTrip`. |
| CLI pacer | `cmd/cvert/pacing.go`, `main.go`, `whoami.go` | One `orgPacer` per invocation, put in the policy by `inv.api()` and configured by `keyOrg` from whoami's rate limit. Threshold `ceil(burst/2)` (at least 1), interval `120 s / requests_per_minute` rounded up to the nanosecond, no pacing for a rate of zero or less, and configuring keeps the send count and the last send time. The invocation's clock can be injected. |
| Quoted-form threshold | `cmd/cvert/config.go` | `suppliedSecrets` applies the 8-byte threshold to each form before deriving its `%q` spelling. |
| Docs | `docs/client.md`, the design, the wrapper plan | The pacing paragraph, `--max-wait 0`, and where pacing sits in the wrapper. |

## Key implementation decisions

- **The CLI tests read request starts from an injected `apiclient.Clock`** that records waits and moves its time forward instead of sleeping. A scripted server stamps each request with that clock and can move it forward to model a slow answer.
- **`TestPacingBeforeAttempt` runs the timeout and cancellation cases inside `synctest`** with the real clock, so the request's deadline and the wait's cancellation are measured in bubble time.

## Gotchas discovered

- **The red run of `TestCheckPacing` took 122 s of real time.** Before the clock was injected, the stub invocation slept through real 60-second `Retry-After` waits. Only the red run against stubs had this cost; the green run took 0.4 s.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/apiclient/... ./cmd/cvert/...:** 0 issues.
- **Tests:** `internal/apiclient` whole once after its last change; `TestAPIClientLinksNoServerPackage` by name; the 54 database-free tests of `cmd/cvert` in one named invocation. `TestCommandsAgainstARealServer` not run. Full suite not run.
