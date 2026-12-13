# Secret Rotation Runbook

This runbook documents step-by-step procedures for rotating secrets used by CVErt Ops. Each procedure includes prerequisites, detailed steps, verification, and rollback instructions. Follow these procedures during scheduled rotation cycles or in response to a suspected credential compromise.

## JWT Key Rotation (dual-key, zero-downtime)

**Prerequisites:** Access to server config (secrets file), ability to trigger SIGHUP or call the admin API reload endpoint.

1. Generate a new JWT secret (>= 32 bytes):

   ```bash
   openssl rand -base64 48
   ```

2. Set `JWT_SECRET_PREVIOUS` to the current `JWT_SECRET` value in the secrets file.

3. Set `JWT_SECRET` to the newly generated value in the secrets file.

4. Reload config:

   ```bash
   # Unix
   kill -HUP <pid>

   # All platforms
   curl -X POST https://<host>/api/v1/admin/reload-config
   ```

5. Wait for all existing tokens to expire:
   - Access tokens: 15 minutes
   - Refresh tokens: 7 days

   > **Warning:** Removing the previous key before tokens expire will immediately invalidate all sessions signed with the old key.

6. Remove `JWT_SECRET_PREVIOUS` from the secrets file.

7. Reload config again (SIGHUP or admin API).

8. **Verify:**

   ```bash
   cvert-ops doctor
   ```

   The `jwt_configuration` check should pass.

**Rollback:** Swap `JWT_SECRET` back to the previous value, clear `JWT_SECRET_PREVIOUS`, and reload config.

## Encryption Key Rotation (dual-key + re-encryption)

`SSO_ENCRYPTION_KEY` encrypts SSO client secrets, TOTP secrets and webhook signing secrets. `serve` and `worker` refuse to start without it. A config reload (SIGHUP or the admin API) is not used for this rotation: a request that has already read the old key still writes with it after a reload, while a restart waits for in-flight requests to finish. The standalone `worker` does not reload at all.

**Prerequisites:** Access to the environment of every `serve` and `worker` process, a database connection for the re-encryption command, and a recent database backup.

1. Generate a new 32-byte key:

   ```bash
   openssl rand -hex 32
   ```

2. For every `serve` and `worker` process, set `SSO_ENCRYPTION_KEY_PREVIOUS` to the current `SSO_ENCRYPTION_KEY` value and `SSO_ENCRYPTION_KEY` to the new value, then restart the process. Under Docker Compose, `docker compose restart` does not apply changed environment variables; recreate the services instead:

   ```bash
   docker compose up -d
   ```

   `docker compose ps` shows the new containers' creation times. After this step every process encrypts with the new key and still decrypts values under the old one.

3. Run re-encryption with the same two variables set:

   ```bash
   cvert-ops rotate-encryption-key
   ```

   It re-encrypts `sso_connections.client_secret_enc`, `mfa_credentials.secret_enc` and `notification_channels.signing_secret_enc` / `signing_secret_secondary_enc` in one transaction and prints a count per table. A value that decrypts with neither key fails the run and changes nothing; the error names the table, the row and, for a webhook channel, the slot. A webhook secondary secret under a lost key can be removed with `POST /api/v1/orgs/{org_id}/channels/{id}/clear-secondary` before running the command again. An undecryptable webhook primary is moved to the secondary slot with `POST .../channels/{id}/rotate-secret` and then cleared the same way; an SSO client secret is replaced by patching the SSO connection with a new `client_secret`; a TOTP secret is replaced by the user re-enrolling TOTP, or by an admin resetting the user's MFA. The command also covers soft-deleted channels, which those endpoints do not reach; for one of those, set the named column to NULL in the database.

4. Wait at least five minutes. TOTP enrollment tokens issued before step 2 carry the secret encrypted under the old key and live five minutes.

5. **Verify:** sign in with a TOTP code, and send a test notification on a webhook channel (`POST /api/v1/orgs/{org_id}/channels/{id}/test`). A `409` with "signing secret cannot be decrypted with the configured keys" means a value was not re-encrypted.

6. Remove `SSO_ENCRYPTION_KEY_PREVIOUS` from every `serve` and `worker` process and restart them (under Compose, `docker compose up -d`). A reload does not remove a loaded key.

**Rollback:** A failed re-encryption leaves every value as it was, so the processes from step 2 keep working. To go back to the old key before step 6, set `SSO_ENCRYPTION_KEY` to the old value and `SSO_ENCRYPTION_KEY_PREVIOUS` to the new one on every process, recreate them, and run `cvert-ops rotate-encryption-key` with those values; values written under the new key are then re-encrypted under the old one.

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

2. Update `DATABASE_URL` in the secrets file with the new credentials.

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
   - `SMTP_USERNAME`
   - `SMTP_PASSWORD`
   - `SMTP_TLS`

2. Reload config (SIGHUP or admin API).

3. **Verify:**

   ```bash
   cvert-ops doctor
   ```

   The `smtp_connectivity` check should pass.

4. Send a test notification to verify end-to-end delivery.

**Rollback:** Revert SMTP credentials in the secrets file and reload config.

## OAuth Client Secret Rotation (provider-specific)

**Prerequisites:** Access to the OAuth provider's developer console (GitHub, Google, etc.).

1. Generate a new client secret in the provider's developer console.

   > **Warning:** Do NOT revoke the old client secret yet. Keep it active until the new secret is verified.

2. Update the corresponding environment variable in the secrets file:
   - GitHub: `GITHUB_CLIENT_SECRET`
   - Google: `GOOGLE_CLIENT_SECRET`

3. **Restart the service.** OAuth config is not hot-reloadable.

4. **Verify:** Test the OAuth login flow end-to-end by signing in with the affected provider.

5. After confirming the new secret works, revoke the old client secret in the provider's developer console.

**Rollback:** Revert to the old secret in the secrets file and restart. Do NOT revoke the old secret until the new secret is verified working.
