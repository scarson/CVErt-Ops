# Header-injection test decodes Inbucket's headers

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-email-headers`
> **Context:** test-suite audit, alert-notify area. Assigned by the orchestrator after the infra session found the defect while building the shared SMTP sink.

## What was built

| Test | File | Change |
|---|---|---|
| `TestEmailSend_SubjectHeaderInjection` | `internal/notify/email_test.go` | `inbucketFullMessage` decoded its header map from `json:"headers"`. Inbucket's v1 API names the field `header` (the infra session's Astra read it in the pinned image's source, `pkg/rest/model/apiv1_model.go:20-32`). The map was therefore always empty, and the "no Bcc header" loop could not fail. Tag fixed. Added: the map is not empty, and the Subject header is present and equals `Normal SubjectBcc: attacker@evil.com`, the injected line collapsed onto the subject |
| `TestEmailSend_InvalidHost` | `internal/notify/email_test.go` | Dials `127.0.0.1` on `closedPort(t)` in place of `localhost:19999` ("unlikely to be listening"), and asserts the error is the failed dial to that address |

## Gotchas discovered

- **go-mail encodes a CR or LF in the subject.** With `EmailSend`'s CR/LF stripping removed, go-mail sends the subject Q-encoded (`=?UTF-8?q?Normal_Subject=0D=0ABcc:_attacker@evil.com?=`), so no Bcc header appears and the Bcc check passes. The sanitiser's removal is caught by the new Subject-value assertion and by the existing CR check on the decoded subject (`msg.Subject` still holds "\r\n"). That was shown in a second run of the break with the Subject check made non-fatal for the run, because `require.Equal` stops the test, so in the first run the later checks never ran. The CR check is itself fatal, so the attacker-mailbox check did not run in either.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **The claim, proved red:** the new non-empty assertion with the old `headers` tag failed with "Should NOT be empty, but was map[]" (`20261214T092756Z-email-headers-red.jsonl`).
- **Tests:** the four `TestEmailSend_*` tests PASS before on dev `db792d41` (`...092948Z-email-before`) and after (`...092847Z-email-after`). `diff-cases`: SAME.
- **Break tests** (each restored with `git checkout`):
  - subject sanitising removed: red on the Subject value (`...092902Z-email-break-bcc`); rerun with that check non-fatal, red on the Subject value and on "subject must not contain CR", while the Bcc check passed (`...093339Z-email-break-bcc-nonfatal`). See Gotchas;
  - a `Bcc` header written directly (`m.SetGenHeader("Bcc", ...)`): red on "Bcc header must not appear" (`...email-break-bcc-header`). With the old tag this check read an empty map and could not fail.
- **golangci-lint** `--allow-parallel-runners ./internal/notify/...`: 0 issues.
