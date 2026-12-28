# Secret Rotation Runbook

This runbook documents step-by-step procedures for rotating secrets used by CVErt Ops. Each procedure includes prerequisites, detailed steps, verification, and rollback instructions. Follow these procedures during scheduled rotation cycles or in response to a suspected credential compromise.

## The secrets file

`CVERTOPS_SECRETS_FILE` names a file of settings that `serve` can take on without a restart: the JWT secrets, the encryption keys, `SMTP_*`, `SIEM_SYSLOG_*` and `LOG_LEVEL`. The standalone `worker` takes on those it uses: the encryption keys, `SMTP_*` and `LOG_LEVEL`. Any other name in the file is ignored.

- **Only a reload reads it.** At startup every process reads its environment, not the file. Make each change in the environment as well (under Docker Compose, in `.env`): otherwise the next restart brings back the environment's older values.
- **Format.** One `KEY=VALUE` per line, `#` for comments. The value is everything after the first `=`, so do not put quotes around it, even if `.env` has them. A reload refuses the whole file, and changes nothing, if a line is not `KEY=VALUE` or a value is invalid.
- **Writing it.** Write a new file and move it over the old one, so that a reload never reads half a file.
- **Under Docker Compose** the file must be in the `app` container: mount its directory (not the file alone, which would keep showing the old file after a move) with a Compose override, and set `CVERTOPS_SECRETS_FILE` to the path inside the container. The container's user (uid 65532) must be able to read it.

**To reload,** do one of these:

```bash
# Unix: the process ID of serve, or of a standalone worker, which has no other way to reload.
kill -HUP <pid>

# Docker Compose ($COMPOSE is defined under "Encryption Key Rotation")
$COMPOSE kill -s HUP app

# All platforms: with the access_token cookie of a signed-in site admin. API keys are refused.
# "Admin Endpoints from the Command Line" in ../production.md says how to get it.
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://<host>/api/v1/admin/reload-config
```

The API answers `{"message":"config reloaded"}`, or `400` if the file was refused; the server log says why. After SIGHUP, look for "config reloaded successfully" (written at `LOG_LEVEL=info` or `debug`) or "config reload failed" in the log. Without `CVERTOPS_SECRETS_FILE` a SIGHUP changes nothing, and the log says so. Reload every `serve` and `worker` process if you run more than one. `GET /api/v1/admin/config` (or Admin > System) shows the settings in force, secrets as `***`.

## JWT Key Rotation (dual-key, zero-downtime)

**Prerequisites:** A secrets file, and a way to reload it (see above).

If the current secret may have leaked, do not keep it as the previous one: leave out step 2, give `JWT_SECRET_PREVIOUS` an empty value and reload once. That signs every user out.

1. Generate a new JWT secret (>= 32 bytes):

   ```bash
   openssl rand -base64 48
   ```

2. In the secrets file, set `JWT_SECRET_PREVIOUS` to the `JWT_SECRET` value in use (on the first rotation, the environment's).

3. Set `JWT_SECRET` to the newly generated value in the secrets file.

4. Reload config.

5. Wait for all existing tokens to expire:
   - Access tokens: 15 minutes
   - Refresh tokens: 7 days

   > **Warning:** Removing the previous key before tokens expire will immediately invalidate all sessions signed with the old key.

6. Remove `JWT_SECRET_PREVIOUS` from the secrets file, or give it an empty value.

7. Reload config again (SIGHUP or admin API). Tokens signed with the previous secret are refused from then on.

   A reload ends the previous secret when `JWT_SECRET_PREVIOUS` is empty in the file, and when its line is missing and either the file sets `JWT_SECRET` or the loaded previous secret came from the file. A file that names neither secret leaves a previous secret from the environment in place: to end that one without a restart, put `JWT_SECRET_PREVIOUS=` in the file.

   `SSO_ENCRYPTION_KEY_PREVIOUS` behaves differently on purpose: no reload removes it. A removed JWT secret only signs users out, while a removed encryption key would make the data still encrypted under it unreadable.

8. **Verify:** `GET /api/v1/admin/config` shows `jwt_secret_previous` as an empty string, and the `jwt_configuration` check of `GET /api/v1/admin/doctor` passes. The `cvert-ops doctor` command checks the environment it runs in, not the settings a running server has reloaded.

**Rollback:** Swap the values of `JWT_SECRET` and `JWT_SECRET_PREVIOUS` and reload config, then finish from step 5. With `JWT_SECRET_PREVIOUS` empty instead, users who signed in or refreshed their session since step 4 are signed out.

## Encryption Key Rotation (dual-key + re-encryption)

`SSO_ENCRYPTION_KEY` encrypts SSO client secrets, TOTP secrets and webhook signing secrets. `serve` and `worker` refuse to start without it. A config reload (SIGHUP or the admin API) is not used for this rotation: a request that has already read the old key still writes with it after a reload, while a restart waits for in-flight requests to finish.

**Startup key check:** at startup, `serve` (after its migrations) and `worker` write an encryption sentinel, a fixed value encrypted under `SSO_ENCRYPTION_KEY`, to the `system_settings` row `encryption_sentinel` if there is none. They refuse to start if the stored sentinel decrypts with neither `SSO_ENCRYPTION_KEY` nor `SSO_ENCRYPTION_KEY_PREVIOUS`: the error begins "refusing to start: encryption sentinel decrypts with neither SSO_ENCRYPTION_KEY nor SSO_ENCRYPTION_KEY_PREVIOUS" (under Compose, see `$COMPOSE logs app`). A database error while writing or reading the sentinel also stops startup, with "refusing to start:" followed by that error. `cvert-ops doctor` reports an undecryptable sentinel as a failed `encryption_sentinel` check. The procedure below never trips the check: step 2 keeps the old key as `SSO_ENCRYPTION_KEY_PREVIOUS`, step 3 re-encrypts the sentinel under the new key, and step 5 removes the previous key only after that.

The check shows only that a configured key is the one the stored sentinel is encrypted under (the key of the first start, or of the last `rotate-encryption-key`). It does not read the other encrypted values, so a key that was already wrong when the sentinel was first written (for example on an installation that had encrypted secrets before this check existed) is not detected; `rotate-encryption-key`, which decrypts every value, is the complete check.

If a process refuses to start because of the sentinel:

- A wrong key reached the process (a typo, a shell variable overriding `.env`, a secrets file holding another value): give it the key in use.
- A key change skipped a step (the new key without the old one as previous, or the previous key removed before step 3): set the old key as `SSO_ENCRYPTION_KEY_PREVIOUS` and continue from step 3.
- The stored sentinel is damaged (for example, the error says "ciphertext too short"): first confirm that the keys are right. Run `rotate-encryption-key` with `SSO_ENCRYPTION_KEY` set to the key you believe is in use and `SSO_ENCRYPTION_KEY_PREVIOUS` set to the same key (or to the previous key during a key change). It decrypts the sentinel last, so if its error begins "system_settings row encryption_sentinel: decrypt value", every other encrypted value decrypted with those keys. For any other error naming that row, resolve the reported error first. Then delete the sentinel as below; the next start writes a new one.
- The key in use is lost: no one can decrypt the stored secrets. Delete the sentinel as below, start the processes with a new key, then replace each secret as step 3 lists for a value that decrypts with neither key.

To delete the sentinel, which holds no secret, connect as the migration role (`DATABASE_URL_MIGRATE`) and run `DELETE FROM system_settings WHERE key = 'encryption_sentinel'`. Migration-only installations do not give the application role `DELETE` on `system_settings`.

**Where the keys live:** each process reads `SSO_ENCRYPTION_KEY` and `SSO_ENCRYPTION_KEY_PREVIOUS` from its environment at startup (under Docker Compose, from `.env`). Docker Compose gives a variable exported in your shell precedence over `--env-file .env`, so when `.env` is the source, run `unset SSO_ENCRYPTION_KEY SSO_ENCRYPTION_KEY_PREVIOUS` in the shell before the Compose commands below. If `CVERTOPS_SECRETS_FILE` is set and the file holds either key, change the file in the same steps as the environment: a later reload reads every key the file gives a value and would put the old value back.

The Compose commands below are those of the production deployment (`docs/deployment/production.md`), run from the repository root. Define them once:

```bash
COMPOSE="docker compose -f docker/compose.yml -f docker/compose.prod.yml --profile app --env-file .env"
```

**Prerequisites:** Access to the environment of every `serve` and `worker` process (and to the secrets file, if it holds the keys), and a recent database backup.

1. Generate a new 32-byte key:

   ```bash
   openssl rand -hex 32
   ```

2. For every `serve` and `worker` process, set `SSO_ENCRYPTION_KEY_PREVIOUS` to the current `SSO_ENCRYPTION_KEY` value and `SSO_ENCRYPTION_KEY` to the new value, then restart the process. Under Docker Compose, `docker compose restart` does not apply changed environment variables; recreate the services instead:

   ```bash
   $COMPOSE up -d
   $COMPOSE ps
   ```

   `ps` shows the new containers' creation times. After this step every process encrypts with the new key and still decrypts values under the old one.

   With more than one `serve` or `worker` process (outside this Compose stack, which runs one `app`), stop every process first and only then start them with the new keys. During a rolling restart, a process already on the new key can create or rotate a webhook secret under it while a process still on the old keys claims that channel's deliveries, and those deliveries fail permanently.

3. Run re-encryption with the same two variables set. Under Compose, run it in the app container, which has them:

   ```bash
   $COMPOSE exec app /cvert-ops rotate-encryption-key
   ```

   It re-encrypts `sso_connections.client_secret_enc`, `mfa_credentials.secret_enc`, `notification_channels.signing_secret_enc` / `signing_secret_secondary_enc` and the encryption key sentinel (the `system_settings` row `encryption_sentinel`) in one transaction and prints a count per table. Check that it ends with "Done", that the counts match the number of SSO connections, TOTP credentials and webhook channels you expect, and that `system_settings` is 1 (0 means no sentinel was stored when the command read the table, for example after it was deleted and before any `serve` or `worker` started; start one and run the command again). A value that decrypts with neither key fails the run and changes nothing; the error names the table, the row and the column. Then, before running the command again:
   - a webhook secondary secret: `POST /api/v1/orgs/{org_id}/channels/{id}/clear-secondary`;
   - a webhook primary secret: `POST .../channels/{id}/rotate-secret` moves it to the secondary slot (give the new secret to the receiving system), then clear the secondary as above;
   - an SSO client secret: patch the SSO connection with a new `client_secret`;
   - a TOTP secret: the user removes and re-enrolls TOTP, or an admin resets the user's MFA;
   - a soft-deleted channel, which those endpoints do not reach: set the named column to NULL in the database;
   - the encryption sentinel (`system_settings row encryption_sentinel`), which holds no secret and is checked after every other value: delete it as described under "Startup key check" above, start a `serve` or `worker`, which writes a new one under `SSO_ENCRYPTION_KEY`, and run the command again.

4. Wait at least five minutes. TOTP enrollment tokens issued before step 2 carry the secret encrypted under the old key and live five minutes.

5. Remove `SSO_ENCRYPTION_KEY_PREVIOUS` from every `serve` and `worker` process (and from the secrets file) and restart them (`$COMPOSE up -d`). A reload does not remove a loaded key.

6. **Verify**, now that only the new key is configured: run `$COMPOSE exec app /cvert-ops doctor` and check that `encryption_sentinel` passes (it fails when the configured keys do not decrypt the sentinel), then sign in with a TOTP code, and send a test notification on a webhook channel (`POST /api/v1/orgs/{org_id}/channels/{id}/test`). Both decrypt with the new key alone. A `409` with "signing secret cannot be decrypted with the configured keys" means the configured key cannot decrypt that channel's primary secret. A secondary secret that cannot be decrypted does not fail the test: the request carries no `X-CVErtOps-Signature-Secondary` header and the log has a warning naming the channel and slot "secondary", so check both on a channel rotated recently. A rejected TOTP code is not by itself evidence: the code may be wrong or expired. A TOTP secret that cannot be decrypted makes the sign-in answer `500`, and the server log has "mfa-verify: verification error" with "decrypt TOTP secret". If a value cannot be decrypted, put the old key back as `SSO_ENCRYPTION_KEY_PREVIOUS` and recreate the processes. If that restores access, the value is still under the old key: run step 3 again, then steps 4 to 6. If it does not, check which keys the processes actually loaded (for example a shell variable overriding `.env`), then the stored value for the account or channel used in the failed check. The verification errors do not name a database row; `rotate-encryption-key` names the table, row and column when it meets a value neither key decrypts.

**Rollback:** A failed re-encryption leaves every value as it was, so the processes from step 2 keep working. To go back to the old key before step 5, set `SSO_ENCRYPTION_KEY` to the old value and `SSO_ENCRYPTION_KEY_PREVIOUS` to the new one on every process, recreate them, and run `rotate-encryption-key` with those values; values written under the new key are then re-encrypted under the old one.

## Database Credential Rotation

**Prerequisites:** Database admin access (ability to ALTER ROLE or create new roles).

1. Create new database credentials:

   ```sql
   -- Option A: Change password on existing role
   ALTER ROLE cvert_app WITH PASSWORD 'new-secure-password';

   -- Option B: Create a new role and grant permissions
   CREATE ROLE cvert_app_v2 WITH LOGIN PASSWORD 'new-secure-password';
   GRANT cvert_app TO cvert_app_v2;
   ```

2. Update `DATABASE_URL` with the new credentials in the environment of every `serve` and `worker` process. It is not read from the secrets file. Under Docker Compose, set `APP_DB_PASSWORD` in `.env` instead, as [App database password](app-db-password.md) describes.

3. **Restart the service.** The database connection pool is initialized at startup and is not hot-reloadable.

   > **Warning:** This causes a brief service interruption. Schedule during a maintenance window.

4. **Verify:**

   ```bash
   cvert-ops doctor
   ```

   The `database_connectivity` check should pass.

5. If using Option B above, revoke the old role after confirming the new credentials work.

**Rollback:** Revert `DATABASE_URL` to the old credentials and restart. Old credentials remain valid until explicitly revoked.

## SMTP Credential Rotation (hot-reloadable)

**Prerequisites:** New SMTP credentials from your email provider.

1. Update the following values in the secrets file:
   - `SMTP_HOST`
   - `SMTP_PORT`
   - `SMTP_FROM`
   - `SMTP_USERNAME`
   - `SMTP_PASSWORD`
   - `SMTP_TLS`

   An empty `SMTP_USERNAME` or `SMTP_PASSWORD` clears the loaded value, and an empty `SMTP_HOST` means that there is no mail server. A missing line, and an empty `SMTP_PORT` or `SMTP_TLS`, keep it. Make the same change in the environment, so that a restart does not bring back the old values.

2. Reload config (SIGHUP or admin API). `serve` sends the next email, of every kind, with the new settings; an email already being sent finishes with the old ones.

3. If you run the standalone `worker`, reload it as well: it sends notifications too. It needs `CVERTOPS_SECRETS_FILE` and takes SIGHUP, not the admin API. Without a secrets file, restart it with the changed environment.

4. **Verify:** the `smtp_connectivity` check of `GET /api/v1/admin/doctor` should pass. It connects to the server the reloaded settings name, but does not sign in to it. The `cvert-ops doctor` command checks its own environment instead.

5. Send a test notification to verify the credentials and end-to-end delivery.

**Rollback:** Revert SMTP credentials in the secrets file and reload config.

## OAuth Client Secret Rotation (provider-specific)

**Prerequisites:** Access to the OAuth provider's developer console (GitHub, Google, etc.).

1. Generate a new client secret in the provider's developer console.

   > **Warning:** Do NOT revoke the old client secret yet. Keep it active until the new secret is verified.

2. Update the corresponding environment variable of `serve` (under Docker Compose, in `.env`). It is not read from the secrets file:
   - GitHub: `GITHUB_CLIENT_SECRET`
   - Google: `GOOGLE_CLIENT_SECRET`

3. **Restart the service** (under Docker Compose, `$COMPOSE up -d`). OAuth config is not hot-reloadable.

4. **Verify:** Test the OAuth login flow end-to-end by signing in with the affected provider.

5. After confirming the new secret works, revoke the old client secret in the provider's developer console.

**Rollback:** Put the old secret back in the environment and restart. Do NOT revoke the old secret until the new secret is verified working.
