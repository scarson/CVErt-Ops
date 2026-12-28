# Inventory: `internal/notify`

Area `alert-notify`. Audited commit `36c52358`. Static analysis plus the baseline log `baseline/internal-notify.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 27 (9,140 lines) | `INV --summary --format md internal/notify`; `wc -l internal/notify/*_test.go` |
| Top-level tests | 199 | `INV --summary` |
| Test cases including subtests | 447 | `TTR B/internal-notify.jsonl` (`summary.md`, "cases") |
| `t.Parallel` at top level | 133; serial 66 | `INV --summary` |
| `NewTestDB(` call sites | 73, all in parallel tests | `INV --summary` |
| `NewTestSMTP(` (Inbucket container) | 2 (`email_test.go:20,70`), both serial | `INV --summary` |
| `httptest.NewServer` | 28 direct, plus `newSlackReceiver` (`slack_worker_test.go:47`) and `loopbackReceiver` (`client_test.go:61`) | `INV --summary` (`NewServer`); `grep -n 'httptest.New' internal/notify/*_test.go` |
| `time.Sleep` | 4: `webhook_test.go:407` (5 s, inside a handler that a cancelled request never reaches), `email_test.go:134` (200 ms poll interval of `waitForMessages`), `slack_worker_test.go:537` (1.1 s, a real request deadline), `worker_slots_test.go` none | `INV --summary` (`Sleep` direct 2, through helpers 2); `grep -n 'time.Sleep' internal/notify/*_test.go` |
| Clients that bypass `safeurl` | `plainHTTPClient()` (`worker_test.go:28`) and `buildTestClient()` (`webhook_test.go:31`), identical bodies; 58 call sites in 7 files | `grep -c 'plainHTTPClient()\|buildTestClient(' internal/notify/*_test.go` |
| `notify.CaptureLog` users | 21 call sites in 4 files | `grep -c 'CaptureLog(' internal/notify/*_test.go` |

### Serial tests and why

All 66 serial tests are pure unit tests except the four in `email_test.go` (two start an Inbucket container): `client_test.go` (7), `email_test.go` (4), `render_test.go` (17), `slack_test.go` (23), `webhook_test.go` (11), `TestChannelWebhookConfig_CustomHeadersReachReceiver`. None calls `Setenv` or replaces the default logger. Their summed time is about 3.1 s, almost all of it the two Inbucket starts (`TestEmailSend_BasicDelivery` 1.99 s, `TestEmailSend_SubjectHeaderInjection` 1.08 s).

## 2. Time

From `TTR B/internal-notify.jsonl`:

- Package elapsed 24.4 s; run window 23.7 s; summed test time 189.6 s (8.0x); mean 8.6 tests in flight.
- 0 to 3.2 s: the serial phase (the email tests). From 3.2 s, the parallel tests start together and all wait for the shared Postgres container: most of them report about 4.5 s, which is the container start and template migration.
- Three tests then run to the end of the window:

| s | Test | Why |
|---|---|---|
| 19.44 | `TestWorker_EmailChannel_InvalidSMTP` (`worker_test.go:520`) | SMTP host `192.0.2.1:25` (TEST-NET, silently dropped): the send waits for go-mail's dial timeout |
| 19.43 | `TestWorker_EmailDigestBranch` (`worker_test.go:1140`) | same host |
| 15.38 | `TestWorker_ResolutionEmailReachesSMTP` (`resolution_test.go:259`) | same host |
| 6.24 | `TestWorker_Digest_MoreCVEsThanQueryLimit` (`worker_test.go:1495`) | 501 `SeedTestCVE` calls (two raw statements each) |
| 4.56 and below | every other DB test | container start, then well under a second of work |

Without the three blackholed SMTP sends, the window would end at about 9.5 s (3.2 s serial phase + 6.2 s for the digest test), an estimated saving of 14 s.

## 3. Fakes and helpers

| Fake / helper | Where | Users | Note |
|---|---|---|---|
| Inline webhook receivers | 28 `httptest.NewServer` calls in `webhook_test.go` (16), `worker_test.go` (9), `worker_slots_test.go` (3), `org_suspension_test.go`, `resolution_test.go`, `slack_delivery_test.go`, `client_test.go` | one per test | 18 of them only write `200 OK`. Each test writes its own handler and its own capture variables |
| `slackReceiver` | `slack_worker_test.go:40` | Slack worker tests | Records bodies and headers under a mutex, with a per-request responder. The general-purpose receiver the inline ones could use |
| `loopbackReceiver` + `clientFor` | `client_test.go:61,72` | 4 tests | The production `BuildSafeClient` reaching a loopback receiver through the private-destination allowlist |
| `plainHTTPClient`, `buildTestClient` | `worker_test.go:28`, `webhook_test.go:31` | 58 sites | Same body twice. Both bypass `safeurl` |
| Mail sink | `testutil.NewTestSMTP` (Inbucket container) | 2 tests | Header-injection test needs a real SMTP server to read headers; `TestEmailSend_BasicDelivery` needs only that a message arrived. Each starts its own container |
| Unreachable SMTP | `192.0.2.1:25` | 3 tests | See section 2 |
| Delivery claim loops | `runClaimUntilAttempted` (`worker_test.go:44`) wraps `testutil.ClaimUntilDeliveriesAttempted`; `ClaimDeliveryWhenDue` used 7 times | | Shared helpers are used; no copied loop. Keep (`dev/testing-pitfalls.md` section 16) |
| Pacer fakes | `pacer_fakes_test.go` | pacer tests | Fake clock; fine |

`internal/testutil` helpers the package could use and does not: none found. CVE seeding: `ingestCVE` (`resolution_test.go:22`) goes through `merge.Ingest`; `worker_test.go` uses `testutil.SeedTestCVE` (raw SQL, 7 call sites, 501 rows in one test).

## 4. Tests that cannot fail, or pass a broken implementation

| Test | Problem | Earlier finding |
|---|---|---|
| `TestSend_DeniedHeaderStripped` (`webhook_test.go:145`) | Discards the result of `Send` (`_ = notify.Send(...)`, line 157). If `Send` failed before sending, the captured headers are empty and `assert.Equal(t, "application/json", gotContentType)` fails, so the test can still fail; but a `Send` that sends and then reports an error passes | "discarding the result of `Send`": **open** |
| `TestBuildSafeClient_ReturnsValidClient` (`webhook_test.go:479`) | Now checks timeout, redirect policy and `MaxConnsPerHost`, but the last only inside `if transport, ok := client.Transport.(*http.Transport); ok`; if the transport type changes, the check is skipped silently. The client built with private destinations (`destinationTransport`) is never checked for `MaxConnsPerHost` | "checks only the timeout": **partly fixed** |
| Delivery-path tests (58 sites) | Use a plain `http.Client`, so the redirect policy, `MaxConnsPerHost` and SSRF checks of the production client are not exercised on the delivery path (`dev/testing-pitfalls.md` section 8, "Production client configuration exercised in tests"). `client_test.go` shows the production client can reach a loopback receiver when `127.0.0.1` and its port are listed as a private destination | health review 2026-03-18 finding I15: **open** |
| `TestSend_ContextCancellation` (`webhook_test.go:404`) | Asserts only `require.Error`; any error passes. The 5 s handler sleep is never reached because the context is cancelled before `Send` | new |
| `TestWorker_GracefulShutdown` (`worker_test.go:1112`) | Cancels before any delivery is in flight; in-flight delivery survival on shutdown is still untested | coverage report 2026-03-18 AQ9 (filed against `internal/worker`): **open** |

No test asserts only what its own fake returned.

## 5. Duplicates

- `plainHTTPClient` and `buildTestClient`: same function twice.
- Loops over rows without `t.Run`: `TestSanitizeSubject` (`render_test.go:219`), `TestSlackSeverity` (`slack_test.go:347`), `TestRedactURL` (`webhook_test.go:374`).

## 6. Placement

None found.

## 7. Output hygiene

The project requires pristine test output. The baseline log holds 26 WARN/INFO lines written to the default logger by 8 tests (`grep '"Action":"output"' B/internal-notify.jsonl | grep -E 'level=(WARN|INFO|ERROR)| (INFO|WARN|ERROR) '`), for example `TestWorker_SlackProgressWriteFailureResendsChunk` ("delivery failed", three lines) and `TestWorker_UnusableSecretFailsPermanently` ("permanent delivery failure"). `notify.CaptureLog` (`export_test.go:164`) and `assertLogged` exist for exactly this.

## 8. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-20 | performance | about 14 s of the 23.7 s window | section 2 | Point the three tests at a local address that refuses at once, with the existing `closedPort` helper (`webhook_test.go:263`). go-mail v0.7.3's default dial timeout is 15 s (Astra checked the module source). The send fails with a connection error, which the worker treats as transient, as before. Assert that the delivery error is a dial error so the test cannot pass on another failure | `worker_test.go`, `resolution_test.go` | Low. Note for Sam: `EmailSend` (`email.go:26`) sets no dial timeout of its own, so in production an unreachable SMTP host holds a delivery for go-mail's default timeout. Not a defect by itself; recorded |
| AN-21 | consistency / security coverage | 58 call sites | section 4 | A helper `receiverClient(t, ports...)` built on `clientFor` (`client_test.go:72`): `notify.BuildSafeClient` with `127.0.0.1`, `127.0.0.0/8` and every receiver port the test uses. Several workers deliver to more than one receiver through one client (`worker_test.go:325-345`, `org_suspension_test.go:81-112`, `slack_worker_test.go:337-346,892-919`). Closed-port tests list the closed port so they still reach a dial failure (`webhook_test.go:254-298`, `worker_test.go:282-310`). Keep as they are: the deliberately unconfigured client (`worker_test.go:232-275`), the timeout override (`webhook_test.go:358-370`), the timeout-free deadline recorder (`slack_worker_test.go:597-647`), and email-only or maintenance tests with no receiver | 7 test files | Medium: `safeurl` may reject something the plain client allowed (for example a redirect test that relies on following); `TestSend_RedirectRejected` builds its own client and is unaffected |
| AN-22 | cannot-fail / weak | 5 tests | `TestSend_DeniedHeaderStripped` (`webhook_test.go:157`), `TestSend_SecondarySignatureAbsentWhenNotSet` (`:219`, a failed send leaves the captured header empty, which is what it asserts), `TestSend_DeniedHeaderMixedCase` (`:236`), `TestSend_ContextCancellation`, `TestBuildSafeClient_ReturnsValidClient` | Require `Send` to succeed; assert `context.Canceled` and drop the unreachable sleep; `require` the transport type. Checking the private-destination client's inner transports needs an in-package test or a test-only accessor (`client.go:129-164`) | `webhook_test.go` | Low |
| AN-23 | inconsistency | 28 inline servers, 18 of them plain 200 receivers | section 3 | Generalise `slackReceiver` into a `receiver` used by the webhook and worker tests | `slack_worker_test.go`, `webhook_test.go`, `worker_test.go`, `worker_slots_test.go` | Low; mechanical. Do with AN-21 (same lines) |
| AN-24 | output hygiene | 26 lines, 8 tests | section 7 | `notify.CaptureLog` in the worker tests and assert the expected lines. Five of the warnings come from the dispatcher's fallback ("fanout: cve not found, using minimal snapshot", `dispatcher.go:123-136`, from `dispatcher_test.go:70,122,132,194` and `worker_test.go:1070`), which the worker's logger does not carry: those need either a logger on `Dispatcher` (production change) or serial `testutil.CaptureDefaultLog`. The baseline attributes a parallel test's lines to whichever test was current, so assign each line to its source before fixing | `worker_test.go`, `slack_worker_test.go`, `signing_secret_worker_test.go`, `dispatcher_test.go`, `org_suspension_test.go`, `resolution_test.go` | Low; the dispatcher part needs a decision |
| AN-25 | performance | about 1 s | two Inbucket containers, serial | One Inbucket container per test binary, tests on distinct mailboxes and parallel (helper request H3) | `email_test.go` | Low; depends on H3 |
| AN-26 | performance (latent) | 1.7 s now; with the Slack deadline test (`slack_worker_test.go:537`, a real 1.1 s wait) it sets the window after AN-20, so the saving here is small | `TestWorker_Digest_MoreCVEsThanQueryLimit` seeds 501 CVEs one `SeedTestCVE` at a time | Seed through `merge.Ingest` with a concurrent loop, or a set-based helper if `infra` adds one (H2) | `worker_test.go` | Low |
| AN-27 | visibility / duplicate | 3 loops; 1 duplicated helper | section 5 | `t.Run` per row; one client helper (AN-21) | `render_test.go`, `slack_test.go`, `webhook_test.go` | Low |
| AN-28 | coverage (earlier finding) | 1 test | `TestWorker_GracefulShutdown` | Report only; an in-flight-on-shutdown test is new coverage, outside this audit's fixes unless the orchestrator assigns it | | |

## 9. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-notify-smtp | AN-20, AN-26 | `worker_test.go`, `resolution_test.go` | No for AN-20. AN-26 through a shared builder needs H2 (with severity and explicit canonical timestamps, `worker_test.go:1524-1552`) |
| U-notify-clients | AN-21, AN-22, AN-23, AN-27 | `webhook_test.go`, `worker_test.go`, `worker_slots_test.go`, `slack_worker_test.go`, `org_suspension_test.go`, `resolution_test.go`, `signing_secret_worker_test.go`, `render_test.go`, `slack_test.go` | No. Lands after U-notify-smtp (shared files) |
| U-notify-logs | AN-24 | `worker_test.go`, `slack_worker_test.go`, `signing_secret_worker_test.go`, `dispatcher_test.go`, `org_suspension_test.go`, `resolution_test.go` | No. Lands after U-notify-clients. The dispatcher part waits on a decision |
| U-notify-mail | AN-25 | `email_test.go` | Yes: H3 |
