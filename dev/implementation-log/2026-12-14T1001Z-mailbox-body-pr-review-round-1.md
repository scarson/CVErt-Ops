# Mailbox body PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-mailbox-body` (PR #404)
**Context:** test-suite audit of 2026-12-14, infra area. This is the follow-up that adds message bodies to `Mailbox.Message`.

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 19) gave the verdict "Mergeable" and raised two points. Both are applied to `TestMailbox_MessageHasTextAndHTMLBodies`:

- **The text part is now quoted-printable UTF-8.** This is how the application's mail library, go-mail, sends it by default. The part carries `token=3Dtext-part` and `caf=C3=A9`, and the test requires `Body.Text` to hold the decoded `token=text-part` and `café`. A reader that returned the part undecoded would fail, where an adopter looking for `token=` would otherwise get `token=3D`.
- **The fixture message gains a fixed `Date` header.** RFC 5322 requires one.

## Quality checks

- The test passes: 1 case (`20261214T100040Z-infra-body-r1.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
