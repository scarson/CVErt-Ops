# Mailbox.Message returns the message body

**Date:** 2026-12-14
**Branch:** `claude/test-audit-mailbox-body`
**Context:** test-suite audit of 2026-12-14, infra area. This is a small follow-up to the shared SMTP sink (PR #389), asked for by the api session through the orchestrator: a test needs to read the reset or verification link from the mail it received.

## What changed

- `testutil.InboxMessageDetail` gains `Body InboxMessageBody`, decoded from Inbucket's `body` object.
- `InboxMessageBody` holds `Text` and `HTML`, which are `body.text` and `body.html`. These names come from the pinned Inbucket source, `pkg/rest/model/apiv1_model.go` at `2d409bb` (`JSONMessageV1.Body`, `JSONMessageBodyV1`).
- `sendTestMail` now sends through a new `sendRawMail`, which also sends whole MIME messages.
- Nothing else changes.

## Tests

`TestMailbox_MessageHasTextAndHTMLBodies` sends a `multipart/alternative` message whose text part and HTML part carry different reset tokens. It requires `Body.Text` to hold only the text token and `Body.HTML` to hold only the HTML token. A reader that returned one part as both, or neither, would fail.

## Quality checks

- Red: BUILD_FAIL (`20261214T095225Z-infra-body-red.jsonl`).
- Green: the new test, `TestMailbox_MessageHasHeaders` and `TestMailbox_ReceivesOnlyItsOwnMail`, 3 cases (`20261214T095236Z-infra-body-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`. The break test follows this commit.
