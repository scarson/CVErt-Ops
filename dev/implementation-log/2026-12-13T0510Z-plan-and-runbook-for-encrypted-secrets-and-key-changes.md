# PLAN and runbook for encrypted secrets and key changes

## What was built

Documentation for design sections 2 and 5 of `dev/plans/2026-12-12-security-gaps-design.md` (encrypt webhook signing secrets at rest, and `rotate-encryption-key` covering every encrypted column).

- PLAN.md §11.3: the signing secrets are AES-256-GCM ciphertext with `"webhook_signing_secret:" + channel_id` as associated data; delivery refuses a missing or undecryptable primary secret and leaves an undecryptable secondary out of the signature; migration 000070 dropped the plaintext secrets, and the recovery is rotate, hand the secret over, replay.
- PLAN.md §7.4: TOTP secrets are covered by `rotate-encryption-key`.
- PLAN.md §17: what `SSO_ENCRYPTION_KEY` encrypts, that `serve` and `worker` require it, and the four-step key change procedure (restart or recreate, run the command, wait five minutes, remove the previous key and restart again).
- PLAN.md §18.1 command list and §19.2: the command's coverage, and that only `serve` reloads keys at runtime.
- PLAN.md §18 open work: removed "webhook signing secrets stored in plaintext" and "TOTP secrets not covered by `rotate-encryption-key`".
- `docs/deployment/runbooks/secret-rotation.md`: the encryption key section rewritten around restarts, the per-table counts, the clear-secondary recovery (and the SQL recovery for a soft-deleted channel) and a rollback that keeps both keys.

## Decisions

- A key change uses restarts, never a reload: a request that read the old key still writes with it after a reload, and the standalone worker does not reload at all.
- The runbook no longer tells the operator to verify with `cvert-ops doctor`'s encryption sentinel check: nothing writes the sentinel, so the check cannot pass (reported as an out-of-scope defect in the design). It verifies with a TOTP sign-in and a channel test instead.

## Quality checks

Documentation only; no tests run for this commit.
