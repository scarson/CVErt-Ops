# Tests that shared a freed port or the default HTTP transport

Two faults let one Go test break another. Both failed CI on branches that did not touch the tests.

## A freed port

`TestMCPStartup` closed a test server and dialled its address as "no connection". A parallel subtest's new server had been given the same port, so the first got an answer (418) and the second an unexpected request. Packages' tests run at the same time, so the port can also go to another process.

- **A dial that must be refused goes to `127.0.0.1:1`**: `cmd/cvert/mcp_test.go`, `cmd/cvert-ops/auto_migrate_test.go`, `TestSyslogWriter_FullQueueDropsAndCounts`, `TestTestEmailChannel_WithholdsSMTPError`, and `TestOIDCStart_DiscoveryFailureKeepsSession`, whose provider is at that address from the start. A port-0 bind is never given port 1.
- **A syslog collector that starts after the writer** (`stoppedCollector` in `internal/secure/syslog_test.go`) keeps one accepted connection open after its listener closes. On Linux the port then refuses connections, is given to nobody and can be listened on again. This was checked in a network namespace with 20 ephemeral ports: port-0 binds and outgoing connections took every other port and never that one, and took it when no connection was kept.
- **`TestSyslogWriter_CollectorDownAtStart` waits for the writer to log a refused connection** before its collector listens. Without the wait the collector can be up before the first dial, and the test passed with a writer that did not retry. It captures the default logger, so it is serial.
- **`TestSyslogWriter_ReconnectsAfterCollectorRestart` already held its port this way**, through the connection its first collector accepted; the same check confirmed it. Only its comment changed.
- **`TestGoldenFeedServer_CheckAtCleanup` dialled a closed server to show it was closed.** It now reads from a connection opened before the close, which only that server can end. The test fails when the close is removed.

## The shared transport

`httptest.Server.Close` closes `http.DefaultTransport`'s idle connections, and an answer with no body puts its connection in the idle pool before `RoundTrip` returns, so a parallel test's close can fail the request (`TestSend_RetryAfter`).

- **`testutil.NewOwnTransport`** gives a test a clone of the default transport and closes its idle connections when the test ends. It was a helper of `internal/api`; `internal/notify` and `internal/api` both use it.
- **Boundary**: a client was changed if a parallel test sends through the default transport and an answer can have no body. Clients of tests that are not parallel, and those whose every answer has a body (golden fixtures, the EPSS feed, the provider sign-in tests' redirects), were left.
- **How they were found**: by reading, then by running the tests with `net/http` replaced through `go test -overlay` by a copy that logs each answer with no body that came through `http.DefaultTransport`. All of `internal/api` ran with a copy of `net` that also logs failed dials, which showed that the email channel test dialled a closed listener's port.
- **Production code**: `SecurityHeadersCheck` in `internal/doctor` uses the default transport. Its tests' servers answer with a body, as `/healthz` does.

`dev/testing-pitfalls.md` section 16 has a rule for each fault.
