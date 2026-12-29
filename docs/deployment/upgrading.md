# Upgrading CVErt Ops

## Upgrade Procedure

### 1. Back Up the Database

Always back up before upgrading:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
  exec -T postgres pg_dump -Fc -U cvert_ops cvert_ops > backup_pre_upgrade_$(date +%Y%m%d_%H%M%S).dump
```

### 2. Build the New Image

Compose builds the app's image from the checkout; no image is published. Note the commit you are on, which a rollback needs, then check out the release to upgrade to (`main` is the development branch) and build. The app keeps running on the old image until you restart it:

```bash
git rev-parse HEAD   # the commit to go back to
git fetch --tags origin
git checkout <release>   # such as v0.1.0
export CVERT_OPS_VERSION=$(git describe --tags)   # the version the app reports
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env build
```

To update the Postgres and Caddy images as well:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env pull --ignore-buildable
```

### 3. Restart Services

**Check the retention settings.** The server does not start when a retention window (`RETENTION_*_DAYS`, `RETENTION_JOB_QUEUE_HOURS`, `AI_LOG_RETENTION_DAYS`) is 0 or below -1. Set -1 to keep that data for ever, or how long to keep it. It also does not start when `RETENTION_MAX_RUNTIME_SECONDS` is outside 1 to 540. The first cleanup runs within seconds of the start and deletes everything past its window, so set the windows before you start the new version.

**Check `SMTP_HOST`.** An unset or empty `SMTP_HOST` means that the instance has no mail server. The default used to be `localhost`. If your mail server runs on the same host and you relied on that default, set `SMTP_HOST=localhost` before you start the new version, or no email is sent. The `smtp_connectivity` check of the doctor connects to every mail server that is set, `localhost` included.

**Check `SMTP_PORT` if it is 25.** Emails go to the port that is set. Earlier versions tried port 587 first when it was 25, and with `SMTP_TLS=true` tried only 587. If your mail server listens on 587, set that.

**If the upgrade includes migration 74** (the database is at version 73 or lower), first stop every `serve` and `worker` process that uses the database, on every host. Migration 74 stores each alert's delivery payload on its alert event. A process of the earlier version that runs after the migration writes events without a payload, and an alert whose delivery was not queued is then never recovered. An alert that was already waiting for recovery before the upgrade is not recovered either. For the Compose install, stop the app and let it finish its work:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env stop --timeout 70 app
```

**If the upgrade includes migration 83** (the database is at version 82 or lower), stop every `serve` and `worker` process first in the same way. Migration 83 lets a watchlist item hold a version. A process of the earlier version takes such an item for every version of the package, and an item added while one runs can miss its first evaluation, so that no alert is sent for vulnerabilities already known.

**If the upgrade includes migration 84** (the database is at version 83 or lower), stop all `serve` and `worker` processes on every host before running migrations or starting any upgraded process. Use the Compose stop command above if applicable. Earlier processes can overwrite package rows without the marks that identify unassessed versions.

Then run the command below, which migrates and starts the upgraded app. Start only upgraded processes on the other hosts.

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env up -d
```

Migrations run automatically on startup. Of several processes that start together, one migrates and the others wait for it (`waiting for another process to finish its migrations`).

If you stop the app while it migrates, it finishes the migration that is running and exits with `stopped by a signal at schema version …`; the next start applies the rest. `cvert-ops migrate` does the same. A process manager that kills the app before the migration has finished (after 90 seconds under the Compose files, and after 30 by default in Kubernetes) leaves it half done: see [A Migration That Did Not Finish](#a-migration-that-did-not-finish).

After migration 84, a background job checks stored CVEs with language packages against the advisory text already in the database. It resumes after a restart and needs no feed download. If a stored advisory lacks a separate summary, a warning present only in that summary can be missed until the feed refreshes the advisory. Until the job reaches a CVE, a check can still clear a version that the advisory did not assess. Watchlists with versions can receive alerts for those CVEs as the job runs. For example, a watchlist covering NetBox 3.2.9 in the design sample would gain 31 matching CVEs, 30 for Django. The number depends on your packages and rules.

To check progress, run this query in the application database. The `after` value is the last CVE of the last saved slice. A fresh installation with no packages needs no job. Finished jobs are subject to retention.

```sql
SELECT id, status, attempts, payload->>'after' AS after_cve, last_error
FROM job_queue
WHERE queue = 'system_assess_versions'
ORDER BY created_at DESC LIMIT 1;
```

A failed slice retries from the same cursor. After five unsuccessful attempts the job becomes `dead`, and restarting the worker will not resume it. Correct the reported error first. If the latest job is dead, the following query schedules another attempt from its saved cursor.

Retention can remove finished jobs after 24 hours by default (`RETENTION_JOB_QUEUE_HOURS`). If no row remains and you need to repeat the assessment, the same query starts a full pass from the beginning. Rechecking unchanged marks does not trigger alerts. The query returns an ID only when it queues a job. It leaves a pending, running or successful job alone.

```sql
WITH latest AS (
    SELECT status, payload FROM job_queue
    WHERE queue = 'system_assess_versions'
    ORDER BY created_at DESC LIMIT 1
)
INSERT INTO job_queue (queue, payload, lock_key, max_attempts)
SELECT 'system_assess_versions', COALESCE((SELECT payload FROM latest), '{}'::jsonb),
       'system:assess_versions', 5
WHERE NOT EXISTS (SELECT 1 FROM latest WHERE status <> 'dead')
ON CONFLICT (lock_key) WHERE status IN ('pending', 'running') DO NOTHING
RETURNING id;
```

### 4. Verify the Upgrade

**If the installation has users but no site admin**, nobody can open the admin pages or the admin endpoints below. An upgrade does not choose one: give the role to an account with the command in [Create First Admin User](getting-started.md#5-create-first-admin-user).

`ACCESS_TOKEN` is the session of a site admin; see [Admin Endpoints from the Command Line](production.md#admin-endpoints-from-the-command-line).

```bash
# Check version
curl -s -b "access_token=$ACCESS_TOKEN" https://your-domain.com/api/v1/admin/version

# Run health check
curl -s https://your-domain.com/readyz

# Run doctor
curl -s -b "access_token=$ACCESS_TOKEN" https://your-domain.com/api/v1/admin/doctor
```

Or use the CLI:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env exec app /cvert-ops doctor
```

All doctor checks should return `pass`.

Some releases change how a CVE's material hash is computed; the release notes say which. Stored CVEs then get a new hash when a feed next updates them, and an alert rule that already fired for such a CVE can fire for it once more.

## A Migration That Did Not Finish

A migration that fails, or whose process is killed, leaves the schema version marked dirty. Until the mark is cleared, `cvert-ops migrate` and every start of `serve` stop with `Dirty database version N. Fix and force version.`, and the doctor's migration check fails. The mark is there because the statements of a migration take effect one by one: some of migration N's can be in place and others not. Only the attempt that failed logs the reason.

If the migration was meant to upgrade a database you have just backed up, restoring the backup and starting again is the simplest way out. Otherwise:

1. Stop every `serve` and `worker` process, so that none starts a migration or uses a half-changed schema. Then check that the database is not still working on the migration, because it goes on with a statement such as `CREATE INDEX CONCURRENTLY` after the process that sent it was killed: `SELECT pid, state, query FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();` must list none of the migration's statements. Wait for such a statement to end, or end it with `SELECT pg_cancel_backend(<pid>);`.
2. Find the version and the reason. Connect to the database as the user that runs migrations: `SELECT version, dirty FROM schema_migrations;`. The reason is in the log of the first failed start, as `migrate up: …`.
3. Remove the reason, such as a full disk, a lock another session holds, or data that a new constraint refuses. If this page or the migration's file names the case, follow that.
4. Open `migrations/<N>_….up.sql` of the version you upgraded to and compare it with the database (`\d <table>` in `psql`) to see which statements took effect. Statements between `BEGIN` and `COMMIT` take effect together or not at all. A `CREATE INDEX CONCURRENTLY` that was cut off leaves an invalid index, which `SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;` lists: `DROP INDEX CONCURRENTLY` it.
5. Set the version to what the database really is:
   - **All statements took effect:** `UPDATE schema_migrations SET dirty = false;`
   - **None did:** `UPDATE schema_migrations SET version = <N - 1>, dirty = false;` (if N is 1, delete the database and create it again instead)
   - **Some did:** undo them by hand, with the matching statements of `migrations/<N>_….down.sql`, then set the version as if none did. A statement that can run twice, such as one with `IF NOT EXISTS`, need not be undone.
6. Start the server, or run `cvert-ops migrate`, again.

Clearing the mark without step 4 can leave out a part of the schema that no later migration adds.

## Emails to Several Recipients

An email delivery that reached some of its channel's recipients has status `succeeded`, and its `last_error` names the others. Earlier versions ended such a delivery as `failed`, and nobody got the message. If you watch deliveries by their status alone, look at `last_error` too.

## Accounts Whose Emails Differ Only in Case

Migration 75 allows one account per email address, whatever its letter case. If two accounts already share an address, such as `Ann@example.com` and `ann@example.com`, the migration stops with `cannot make account emails unique regardless of letter case`, changes no account, and the server does not start. Only the first attempt logs that message: every later one logs `Dirty database version 75`. To continue, connect to the database as the user that runs migrations:

1. List the accounts that share an address:
   ```sql
   SELECT lower(email) AS address, id, email, created_at, last_login_at
   FROM users
   WHERE lower(email) IN (SELECT lower(email) FROM users GROUP BY lower(email) HAVING count(*) > 1)
   ORDER BY address, created_at;
   ```
2. Decide which account keeps each address and give every other one a different address: `UPDATE users SET email = '<other address>' WHERE id = '<id>';`. Nothing is merged: each account keeps its own organizations, rules and API keys.
3. Clear the failed migration's mark: `UPDATE schema_migrations SET version = 74, dirty = false;`
4. Start the server, or run `cvert-ops migrate`, again.

If migration 75 was interrupted, or stopped with `could not create unique index "users_email_lower_uq"` because an account with a shared address was created while it ran, follow the same steps. Step 1 then may list no account; go on with step 3.

## CPE Watchlists, Red Hat and Microsoft Products

Red Hat, and some records of the CVE Program, name products in the CPE 2.2 form (`cpe:/o:redhat:enterprise_linux:9`). Versions that stored these names as sent could not match them with any CPE watchlist item. They are stored in the CPE 2.3 form (`cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*`), so an item you already have, such as `cpe:2.3:o:redhat:enterprise_linux:`, can start to match CVEs from Red Hat, and its rules send more alerts.

Earlier versions also stored a Red Hat release only once it had a fix. A release without one is stored too when Red Hat gives its state as "Affected", "Will not fix", "Fix deferred" or "Out of support scope", so an item for that release matches the CVE. A release that is only "Not affected" or "Under investigation" is not stored.

Microsoft's security advisories (the `msrc` feed) name products and give no CPE. Earlier versions stored the names, such as `Windows Server 2022 <10.0.20348.4773`, as if they were CPEs, and no item could match them. They are stored as product names instead, used where neither the CVE record nor NVD's copy of it names Microsoft. An `affected.cpe_product` condition such as `microsoft:windows_server_2022` matches them. A CPE watchlist item still matches a Microsoft product only through the CPEs of NVD or the CVE record.

A CVE stored by an earlier version stays as it is until its source next changes the record and the feed reads it again. To convert every stored CVE instead, make the feeds read all their records again:

1. Stop every `serve` and `worker` process, so that no running feed job writes its position back.
2. Connect to the database as the user that runs migrations and clear the feeds' positions: `UPDATE feed_sync_state SET cursor_json = NULL WHERE feed_name IN ('redhat', 'mitre');`. Add `'msrc'` to the list to convert Microsoft's names too. That removes the names from the CPE lists but adds few matches, because nearly every such CVE's own record names Microsoft already.
3. Start the upgraded processes.

The Red Hat feed reads two records a second and the Microsoft feed one, so a full read takes hours, over several runs. Each CVE whose list of CPEs changes gets a new material hash: every alert rule that matches it, on whatever condition, can fire once more. That is most of Red Hat's CVEs and, with `'msrc'`, nearly all of Microsoft's.

## Alert Rules and Saved Searches Without a Value

Earlier versions stored an alert rule or a saved search with a list that names nothing: `[]`, `null` or a list with a `null` in it. `not_in` and `contains_all` with an empty list matched every CVE, `in` and `contains_any` matched none, and a `null` item was read as an empty text. The API refuses such values, and those that are already stored are not evaluated:

- An alert rule that is running goes to status `error` the next time it is evaluated. It sends no more alerts, and nobody is notified of that. The server logs one line with the rule's ID and the reason. Other rules are not affected.
- An alert rule that is not running keeps its status, and activating it answers 422 with the reason.
- Running a saved search answers 422 with the reason.

Migrations change none of them, because only their owner knows what the list was meant to hold. To find them before or after the upgrade:

1. Connect to the database as the user that runs migrations and list them:
   ```sql
   SELECT 'alert rule' AS kind, org_id, id, name, status FROM alert_rules
   WHERE deleted_at IS NULL AND (jsonb_path_exists(conditions, '$[*].value[*] ? (@ == null)')
      OR jsonb_path_exists(conditions, 'strict $[*].value ? (@.type() == "array" && @.size() == 0)', silent => true))
   UNION ALL
   SELECT 'saved search', org_id, id, name, NULL FROM saved_searches
   WHERE deleted_at IS NULL AND (jsonb_path_exists(query_json, '$.conditions[*].value[*] ? (@ == null)')
      OR jsonb_path_exists(query_json, 'strict $.conditions[*].value ? (@.type() == "array" && @.size() == 0)', silent => true));
   ```
2. Have a member of each organization open the rule or the search in the web application, choose **Edit**, and give the list its items or remove the condition. The page names the condition at fault. With the API, send the corrected `conditions` or `query_json` with `PATCH`.
3. A rule in status `error` stays there when it is corrected. Choose **Activate** on its page, or send `"enabled": true` with the correction.

## Single Sign-On Redirect URIs

Each organization has two addresses of its own for single sign-on: one address per organization for sign-in and one for linking accounts. **An organization with a connection must register them at its identity provider. Until it does, nobody can sign in or link an account through the connection**, because the provider refuses the address or sends the browser to one that answers 404. Other ways to sign in are not affected, and members keep their links.

1. Before the upgrade, connect to the database as the user that runs migrations and list the organizations that have a connection. The first line lets a user that is not a superuser see every organization's rows; without it the list is empty.
   ```sql
   SET app.bypass_rls = 'on';
   SELECT o.id, o.name, c.issuer_url FROM sso_connections c JOIN organizations o ON o.id = c.org_id;
   ```
2. At the identity provider of each one, add both redirect URIs to the application, with your `EXTERNAL_URL` and the ID from the first column:
   - `https://your-domain.com/api/v1/auth/oidc/<organization ID>/callback`
   - `https://your-domain.com/api/v1/auth/oidc/<organization ID>/link-callback`

   Register them exactly, without a wildcard. After the upgrade, the organization's single sign-on settings show them with copy buttons. Where they go:

   | Provider | Place |
   |---|---|
   | Okta | Admin Console, **Applications** > **Applications**, the application, **General** tab, **Edit**: **Sign-in redirect URIs** |
   | Microsoft Entra ID | Entra admin center, **App registrations**, the application, **Authentication**: **Add Redirect URI**, platform **Web** |
   | Keycloak | Admin Console, the realm, **Clients**, the client, **Settings** tab: **Valid redirect URIs** |
   | Google Workspace | Google Cloud console, **Google Auth Platform** > **Clients**, the client: **Authorized redirect URIs**. Google says that a change can take from 5 minutes to a few hours. |

3. After the upgrade, remove `/api/v1/auth/oidc/callback` and `/api/v1/auth/oidc/link-callback` from the application at the provider, and any wildcard that stood for them. The server does not answer there.
4. After the upgrade, remove the links that belong to no membership. Removing a member removes their links, and deleting a connection removes all of its links, but the upgrade does not change links stored before it. Connect as in step 1. Where it can see no connection at all, the statement removes nothing.
   ```sql
   BEGIN;
   SET LOCAL app.bypass_rls = 'on';
   DELETE FROM user_identities i WHERE i.provider LIKE 'oidc:%'
     AND EXISTS (SELECT 1 FROM sso_connections)
     AND NOT EXISTS (
       SELECT 1 FROM sso_connections c JOIN org_members m ON m.org_id = c.org_id
       WHERE i.provider = 'oidc:' || c.id AND m.user_id = i.user_id);
   COMMIT;
   ```

Only active members of the organization can sign in through its connection.

## Single Sign-On Email Domains

`POST /api/v1/auth/discover` finds an organization's connection by an email domain only after the organization has proven that it controls the domain. The upgrade marks no domain as verified. The app's own login page does not use discovery, so nobody is locked out; a script or portal of yours that calls it gets no connection until the domains are verified.

An owner opens the organization's single sign-on settings, adds the TXT record shown for each domain at the DNS provider, and presses **Verify**. The record can be deleted afterwards. The server must be able to resolve public DNS names. For a test installation, `SSO_DOMAIN_VERIFICATION=false` turns the check off.

A rollback below migration 82 keeps one organization per domain: the one that has it verified, or one of those that list it.

## Rollback Procedure

If the upgrade fails:

### 1. Stop the New Version

Stop the app and leave Postgres running, which the next step needs:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env stop app
```

### 2. Roll Back Database Migrations

`cvert-ops migrate` only applies migrations, so the rollback uses the golang-migrate command line, here from its official image. Run it from the repository root while the checkout is still the version you upgraded to: the older version does not have the files that undo the newer migrations. The commands connect from inside the Postgres container, where the image accepts local connections without a password. If you changed `POSTGRES_USER` or `POSTGRES_DB`, change `cvert_ops` in the URL to match.

```bash
migrate_db() {
  docker run --rm --network container:cvert-ops-postgres \
    -v "$PWD/migrations:/migrations:ro" migrate/migrate:v4.20.1 -path /migrations \
    -database 'postgres://cvert_ops@127.0.0.1:5432/cvert_ops?sslmode=disable&x-multi-statement=true' "$@"
}

migrate_db version   # print the current migration version
migrate_db down 1    # roll back one migration
```

Repeat `down 1` until `version` prints the version from before the upgrade. Keep `x-multi-statement=true` in the URL: without it, a migration that creates or drops an index `CONCURRENTLY` fails and leaves the schema marked dirty.

If you rolled back migration 55 on a Docker Compose install, restore the table privileges it revoked. Compose installs held these before migration 55 through the default privileges in `docker/init-app-role.sh`. Without them, `/readyz` returns 503, and security events, retention and CVE alias promotion fail with `permission denied`:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
  exec -T postgres psql -U cvert_ops -d cvert_ops -v ON_ERROR_STOP=1 -c "
    GRANT SELECT ON schema_migrations TO cvert_ops_app;
    GRANT SELECT, INSERT, DELETE ON security_events TO cvert_ops_app;
    GRANT DELETE ON ai_usage_counters, cves, cve_search_index TO cvert_ops_app;"
```

Other installs did not hold these privileges before migration 55 and can skip this step.

### 3. Restore the Previous Image

Check out the commit you noted before the upgrade and build it again:

```bash
git checkout <previous commit>
export CVERT_OPS_VERSION=$(git describe --tags --always)
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env up -d --build
```

### 4. Restore from Backup (if needed)

If migration rollback doesn't cleanly restore the schema:

```bash
COMPOSE="docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env"

# Start only Postgres, then drop and recreate the database
$COMPOSE up -d postgres
$COMPOSE exec -T postgres psql -U cvert_ops -d postgres -c "DROP DATABASE cvert_ops;"
$COMPOSE exec -T postgres psql -U cvert_ops -d postgres -c "CREATE DATABASE cvert_ops OWNER cvert_ops;"

# Restore from backup
$COMPOSE exec -T postgres pg_restore -U cvert_ops -d cvert_ops < backup_pre_upgrade.dump

# Restart the previous version
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env up -d
```

## Migration Safety

CVErt Ops migrations follow these safety conventions:

- **Advisory lock**: Only one instance runs migrations at a time. If two instances start simultaneously, one waits.
- **Concurrent indexes**: All `CREATE INDEX` operations use `CONCURRENTLY` to avoid locking tables during migration.
- **Reversible**: Every migration has an `up` and `down` file. Down migrations are tested.
- **Auto-migrate**: The `serve` command runs pending migrations on startup before accepting traffic.

## Version Compatibility

Releases are tags such as `v0.1.0`, listed on the [releases page](https://github.com/scarson/cvert-ops/releases). While the first number is 0, a release that raises the second number can change settings or the API in ways that need action; one that raises only the third holds fixes. The release notes list:

- **Breaking changes**: what to change before or after the upgrade
- **Settings**: new or changed environment variables
- **Migrations**: the schema version of the release

## See Also

- [Upgrade Checklist Runbook](runbooks/upgrade-checklist.md) — step-by-step verification
- [Database Recovery Runbook](runbooks/db-recovery.md) — backup and restore procedures
