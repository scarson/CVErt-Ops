# Notify send tests fail when the send fails

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-notify-send-asserts`
> **Context:** test-suite audit, alert-notify area, findings AN-22 and AN-27 in `dev/test-suite-audits/2026-12-14/inventory-internal-notify.md`. AN-9 (`t.Run` in `internal/alert/kev_fields_test.go:19,136`) was already done in PR #345. Both loops run their rows as subtests on dev (`kev_fields_test.go:59,166`), so nothing changes there.

## What was built

| Test | File | Change |
|---|---|---|
| `TestSend_DeniedHeaderStripped`, `TestSend_SecondarySignatureAbsentWhenNotSet`, `TestSend_DeniedHeaderMixedCase` | `internal/notify/webhook_test.go` | `require.NoError` on `Send`. Each checks what the receiver saw, and a failed send left the captured headers empty. Some of their checks accepted that: "not 0", "not forged", and in the secondary-signature test, "empty" |
| `TestSend_ContextCancellation` | same | `require.ErrorIs(err, context.Canceled)` in place of any error, and a request counter that must stay at 0. The 5 s sleep in the handler, which a cancelled send never reached, is gone |
| `TestBuildSafeClient_ReturnsValidClient` | same | Requires the client's transport to be an `*http.Transport` before checking `MaxConnsPerHost`. Before, it checked only if the type assertion succeeded |
| `TestBuildSafeClient_PrivateDestinationsKeepClientLimits` (new) | `internal/notify/client_transport_test.go` (new, package `notify`) | The client built with private destinations listed: 10 s timeout, the redirect policy, and both inner safeurl transports (`destinationTransport.public` and `.private`) as `*http.Transport` capped at 50. In-package, so no production accessor is needed |
| `TestSanitizeSubject`, `TestSlackSeverity`, `TestRedactURL` | `render_test.go`, `slack_test.go`, `webhook_test.go` | One subtest per row (AN-27): 4, 18 and 3 rows. `TestRedactURL`'s subtests are parallel, like its parent |

No production change. None of the fan-out work's held files is touched.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **Tests:** before, on dev `833f6ddc`: PASS, 8 cases (`20261214T101156Z-an22-before.jsonl`). After: PASS, 34 cases (`...101655Z-an22-after.jsonl`).
- **diff-cases:** 0 removed, 0 status changed, 26 added (the 25 row subtests and the new private-destination test).
- **`--race --count 3`:** PASS (`...101713Z-an22-race3.jsonl`).
- **Break tests** (each restored with `git checkout`):
  - the three header tests sending to `http://127.0.0.1:1`: all three red on `require.NoError` (`an22-break-sendfails`);
  - `Send` building its request with `context.WithoutCancel(ctx)`: `TestSend_ContextCancellation` red, "Expected error with \"context canceled\" in chain but got nil" (`an22-break-ctx`);
  - `buildSafeurlClient` not setting `MaxConnsPerHost`: both client tests red, public and private transports at 0 (`an22-break-maxconns`).
- **golangci-lint** `--allow-parallel-runners ./internal/notify/...`: 0 issues.

## Review round (Astra, turn 22)

Astra found that requiring the send to succeed was not enough. Fixed in `99c2a752`:
- **The secondary-signature test** read the header with `Get`, which returns `""` for a header sent with an empty value as well as for a missing one. It now reads `Header.Values` and also checks that the primary signature arrived.
- **The denied-header tests** checked fewer headers than their comments said. Both now check the real timestamp and HMAC through one helper, `assertTimestampAndSignature`, which `TestSend_HMACHeadersCorrect` also uses. The mixed-case test also checks the Host and Transfer-Encoding it sends.
- **The cancellation test** closes the server before reading its count.

Checks after the fixes:
- 35 cases PASS (`...102114Z-an22-after2`); `--race --count 3` PASS (`...102211Z-an22-race3b`); lint 0 issues.
- Break: custom headers re-applied after the computed ones. Both denied-header tests red on Content-Type, the timestamp and the HMAC (`an22-break-denylist`).
- Break: the secondary header sent empty when unset. Red, where `Get` would have passed (`an22-break-secondary-empty`).
