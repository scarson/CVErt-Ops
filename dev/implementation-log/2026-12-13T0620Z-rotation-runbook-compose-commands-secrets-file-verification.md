# Rotation runbook: Compose commands, secrets file, verification

## What changed

Codex review round 1 of the webhook secret encryption branch found three gaps in the encryption key rotation runbook (`docs/deployment/runbooks/secret-rotation.md`) and PLAN.md §17:

- The runbook said `docker compose up -d`, which from the repository root finds no Compose file, and without `--profile app` starts no application. It now uses the production invocation from `docs/deployment/production.md` (both files, `--profile app`, `--env-file .env`) and runs the command in the app container (`exec app /cvert-ops rotate-encryption-key`).
- A deployment that keeps the keys in `CVERTOPS_SECRETS_FILE` must change the file in the same steps as the environment: a later reload reads every key the file gives a value and would restore the old key.
- Verification ran while both keys were configured, so it could not show that the previous key was no longer needed. It now runs after the previous key is removed, and its failure path puts the previous key back and reruns the command. Step 3 also says to check the command's "Done" line and per-table counts.

## Tests

Documentation only.
