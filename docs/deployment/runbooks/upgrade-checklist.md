# Runbook: Upgrade Checklist

Step-by-step verification for CVErt Ops version upgrades.

## Pre-Upgrade

- [ ] Read the release notes for the target version
- [ ] Check for breaking changes or new required environment variables
- [ ] Back up the database:
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
    exec -T postgres pg_dump -Fc -U cvert_ops cvert_ops > backup_pre_upgrade_$(date +%Y%m%d).dump
  ```
- [ ] Verify the backup is valid:
  ```bash
  pg_restore --list backup_pre_upgrade_*.dump | head -5
  ```
- [ ] Note the current migration version (for rollback):
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
    exec postgres psql -U cvert_ops -d cvert_ops \
    -c "SELECT version, dirty FROM schema_migrations;"
  ```
- [ ] Note the current app version (`ACCESS_TOKEN`: see [Admin Endpoints from the Command Line](../production.md#admin-endpoints-from-the-command-line)):
  ```bash
  curl -s -b "access_token=$ACCESS_TOKEN" https://your-domain.com/api/v1/admin/version
  ```
- [ ] Schedule a maintenance window if needed
- [ ] Notify users of planned downtime (if applicable)

## Upgrade

- [ ] Note the commit you are on (for rollback), then get and build the new release:
  ```bash
  git rev-parse HEAD
  git fetch --tags origin
  git checkout <release>   # such as v0.1.0
  export CVERT_OPS_VERSION=$(git describe --tags)
  docker compose -f docker/compose.yml -f docker/compose.prod.yml \
    --profile app --env-file .env build
  ```
- [ ] If the database is at migration 73 or lower, stop every `serve` and `worker` process, on every host, before the next step migrates it (see "Restart Services" in [Upgrading](../upgrading.md)). For the Compose install:
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml \
    --profile app --env-file .env stop --timeout 70 app
  ```
- [ ] Restart services (start only upgraded processes):
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml \
    --profile app --env-file .env up -d
  ```
- [ ] Watch startup logs for migration output:
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml \
    --profile app --env-file .env logs -f app --since 1m
  ```

## Post-Upgrade Verification

- [ ] Check liveness:
  ```bash
  curl -s https://your-domain.com/healthz
  # Expected: {"status":"alive"}
  ```
- [ ] Check readiness:
  ```bash
  curl -s https://your-domain.com/readyz
  # Expected: {"status":"ready","checks":[...all pass...]}
  ```
- [ ] Check version:
  ```bash
  curl -s -b "access_token=$ACCESS_TOKEN" \
    https://your-domain.com/api/v1/admin/version
  # Expected: new version number
  ```
- [ ] Run doctor:
  ```bash
  curl -s -b "access_token=$ACCESS_TOKEN" \
    https://your-domain.com/api/v1/admin/doctor
  # Expected: all checks pass
  ```
- [ ] Verify feed status:
  ```bash
  curl -s -b "access_token=$ACCESS_TOKEN" \
    https://your-domain.com/api/v1/admin/feeds
  # Expected: feeds running, no new failures
  ```
- [ ] Check for failed deliveries:
  ```bash
  curl -s -b "access_token=$ACCESS_TOKEN" \
    "https://your-domain.com/api/v1/admin/deliveries?status=failed&limit=5"
  # Expected: no new failures
  ```
- [ ] Spot-check the web UI — login, search CVEs, view a watchlist
- [ ] Check application logs for errors:
  ```bash
  docker compose -f docker/compose.yml -f docker/compose.prod.yml \
    --profile app --env-file .env logs app --since 5m | grep -i error
  ```

## Rollback (if needed)

If any verification step fails:

1. Stop the application:
   ```bash
   docker compose -f docker/compose.yml -f docker/compose.prod.yml \
     --profile app --env-file .env stop app
   ```
2. Roll back migrations one at a time with the golang-migrate image, before you check out the previous version: the commands are under "Roll Back Database Migrations" in [Upgrading](../upgrading.md).
   If this rolls back migration 55 on a Docker Compose install, restore the table privileges it revoked: see the command under "Roll Back Database Migrations" in [Upgrading](../upgrading.md).
3. Check out the commit you noted before the upgrade
4. If migration rollback fails, restore from backup:
   ```bash
   docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
     exec -T postgres pg_restore -U cvert_ops -d cvert_ops --clean --if-exists < backup_pre_upgrade.dump
   ```
5. Build and start the previous version:
   ```bash
   export CVERT_OPS_VERSION=$(git describe --tags --always)
   docker compose -f docker/compose.yml -f docker/compose.prod.yml \
     --profile app --env-file .env up -d --build
   ```

See [Upgrading](../upgrading.md) for detailed rollback procedures.
