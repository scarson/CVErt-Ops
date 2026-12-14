# 2026-12-14 20:50Z — reroute.To forwards through a private transport

**Plan:** `dev/plans/2026-12-14-reroute-private-transport-plan.md` (cause, evidence, wider exposure).

**What was built.**
- `reroute.To` now forwards through its own `http.DefaultTransport.(*http.Transport).Clone()`. Before, it forwarded through `http.DefaultTransport` itself.
- A package comment gives the reason, with Go 1.27.5 source lines.
- A regression test, `TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport`.

**Why.**
- `TestTo_LeavesTheCallersRequestUnchanged` failed once in CI with "http: CloseIdleConnections called".
- `httptest.Server.Close` closes the idle connections of `http.DefaultTransport`.
- For a bodyless response, `readLoop` pools the connection before handing the response to `RoundTrip`. A close in that gap can fail the round trip.

**Decisions.**
- **A clone per `To` call, as the orchestrator approved.** Each clone's connections go only to its target server and end when that server closes. `To`'s signature is unchanged.
- **The regression test opens the gap on purpose.** It uses an `httptrace` `PutIdleConn` hook, which Go calls on the read-loop goroutine inside the gap; the orchestrator proposed this design.
- **The test is serial,** because it closes the shared pool.
- **It also checks that the target is still bodyless and that the hook ran,** so it cannot pass vacuously.

**Gotchas.**
- WSL's mise `go/1.27` links to 1.27.4, not 1.27.5. The functions in the race are identical in the two versions.
- The natural rate was 4 failures in 25,000 package runs under `-race` on Linux, too low to prove a fix alone.
- `testutil.NewFixtureClient`, `NewURLRewriteTransport` over the default transport, and `http.DefaultClient` have the same exposure. The sites are counted in the plan; whether they change is the orchestrator's decision.

**Quality checks.**
- Targeted reproduction: 128 of 3,000 failed before, 0 after.
- Regression test: failed 20 of 20 runs before, passed 200 of 200 after.
- Case sets SAME in the nine converted packages (Windows, without `-race`).
- Lint: 0 issues.
- Astra review, turns 43 and 44: mergeable; all findings applied.
