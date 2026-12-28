# Rotation runbook: shell overrides, cutover order and verification signals

## What changed

Codex review round 2 of the webhook secret encryption branch found three gaps in the encryption key rotation procedure (`docs/deployment/runbooks/secret-rotation.md`, PLAN.md §17):

- Docker Compose gives a variable exported in the shell precedence over `--env-file .env`, so an exported old key could stay active. The runbook says to `unset SSO_ENCRYPTION_KEY SSO_ENCRYPTION_KEY_PREVIOUS` before the Compose commands.
- With more than one `serve` or `worker` process, a rolling restart lets a process on the new key write a webhook secret that a process still on the old keys cannot decrypt, and those deliveries fail permanently. The procedure now stops every process before starting any with the new keys. The Compose stack runs one `app`, so it is not affected.
- Verification treated any TOTP failure as a value still under the old key. A wrong or expired code is a plain rejection; an undecryptable TOTP secret answers `500` and logs "mfa-verify: verification error" with "decrypt TOTP secret" (`internal/api/auth_mfa.go`). The runbook names those signals and says what to check when restoring the previous key does not restore access.

## Tests

Documentation only.
