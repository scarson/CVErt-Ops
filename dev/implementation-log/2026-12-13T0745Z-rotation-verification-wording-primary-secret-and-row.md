# Rotation verification wording: primary secret, and where the row comes from

## What changed

Codex review round 3 found two wording problems in the key change verification guidance (CLI help in `cmd/cvert-ops/rotate.go`, PLAN.md §17, `docs/deployment/runbooks/secret-rotation.md`):

- The guidance said a webhook channel test answers `409` for any value still under the old key. Only the primary secret does that; an undecryptable secondary is left out of the signature with a warning in the log (the primary decides whether a channel signs). The text now names the primary, and the runbook says to check for the `X-CVErtOps-Signature-Secondary` header and the warning on a recently rotated channel.
- The runbook told the operator to check "the row the error names", but the verification errors (channel test `409`, TOTP `500`) name no database row. It now says to start from the account or channel used in the failed check, and that `rotate-encryption-key` names the table, row and column when it meets a value neither key decrypts.

## Tests

Text only (a help string and documentation).
