# Production Deployment

Guide for hardening CVErt Ops for production use.

## TLS Termination

CVErt Ops does not terminate TLS directly. Use a reverse proxy:

- **Caddy** (included in Docker Compose) — automatic ACME/Let's Encrypt
- **nginx** — manual cert management or certbot
- **AWS ALB / Azure App Gateway** — managed TLS

See [TLS Configuration](tls.md) for detailed setup instructions.

Set these env vars when behind a reverse proxy:

```bash
EXTERNAL_URL=https://cvert.example.com
COOKIE_SECURE=true
TRUSTED_PROXIES=172.16.0.0/12   # Docker bridge network
```

## Docker Compose Production Overlay

Use the production overlay for resource limits, log rotation, and production defaults:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env up -d
```

The overlay needs a Docker Compose version that supports the `!reset` and `!override` merge tags (tested on v2.35). An older version stops with a parse error.

The overlay provides:
- Resource limits on all containers (CPU + memory)
- JSON log rotation (10 MB × 5 files per container)
- Production environment defaults (`APP_ENV=production`, `LOG_FORMAT=json`)
- `COOKIE_SECURE=true` for HTTPS-only cookies
- Every application setting read from `.env`, except `POSTGRES_PASSWORD` and `DATABASE_URL_MIGRATE`, which stay out of the app container
- No Mailpit: set `SMTP_HOST` and `SMTP_PORT` to your mail relay. `.env.example` points them at a local trap, which the app container cannot reach. An unset or empty `SMTP_HOST` means that the instance has no mail server: it sends no email, and an email channel fails with an error that says so
- Host ports on Caddy only (see below)

### Host Ports

Only Caddy publishes host ports (80 and 443). Postgres, the app and the metrics port are reachable only from other containers, so a host firewall is a second layer rather than the only one.

Reach Postgres through its container:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
  exec postgres psql -U cvert_ops -d cvert_ops
```

## Backup Strategy

### PostgreSQL Backups

Use `pg_dump` for logical backups, run inside the Postgres container. These commands use the default `POSTGRES_USER` and `POSTGRES_DB` (`cvert_ops`):

```bash
# Full backup
docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
  exec -T postgres pg_dump -Fc -U cvert_ops cvert_ops > backup_$(date +%Y%m%d_%H%M%S).dump

# Restore
docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env \
  exec -T postgres pg_restore -U cvert_ops -d cvert_ops --clean --if-exists < backup_20260310.dump
```

Automate with cron, from the directory holding the checkout and `.env`:

```bash
# /etc/cron.d/cvert-ops-backup
0 2 * * * root cd /opt/cvert-ops && docker compose -f docker/compose.yml -f docker/compose.prod.yml --env-file .env exec -T postgres pg_dump -Fc -U cvert_ops cvert_ops > /backups/cvert_ops_$(date +\%Y\%m\%d).dump 2>> /var/log/cvert-backup.log
0 3 * * * root find /backups -name "cvert_ops_*.dump" -mtime +30 -delete
```

For larger deployments, consider:
- **pg_basebackup** for physical backups with point-in-time recovery (PITR)
- **WAL archiving** for continuous backup
- **pgBackRest** for managed backup/restore with compression and parallel operation

### What to Back Up

| Component | Method | Frequency |
|-----------|--------|-----------|
| PostgreSQL | `pg_dump` or WAL archiving | Daily minimum |
| `.env` file | File copy | On change |
| Docker volumes | Volume backup | Weekly |
| TLS certificates | File copy | On renewal |

## Resource Sizing

One machine runs everything: PostgreSQL, the app and Caddy.

| Team | CPU | Memory | Example (AWS EC2) |
|------|-----|--------|-------------------|
| Small, fewer than 10 users | 2 cores | 2 GB | t3.small |
| About 50 users, active feed ingestion | 4 cores | 4 GB | c7i.xlarge |

Cloud machines with 4 cores usually come with 8 GB or more, and a c7i.xlarge has 8 GB. To make use of memory beyond 4 GB, raise PostgreSQL's memory limit first, together with the settings under [PostgreSQL Tuning](#postgresql-tuning).

An upgrade builds the image on this machine. Each build step takes about 500 MB of memory at its peak, beside the running containers. On the 2 GB machine, add 2 GB of swap: the containers' memory limits add up to 2.25 GB, and a build comes on top.

The production overlay limits what each container may use. The limits are ceilings, not reservations, so they can add up to more than the machine has:

| Component | CPU limit | Memory limit |
|-----------|-----------|--------------|
| PostgreSQL | 2 cores | 1 GB |
| App server | 2 cores | 1 GB |
| Caddy | 1 core | 256 MB |

### PostgreSQL Tuning

For production workloads, tune these PostgreSQL parameters:

```
shared_buffers = 256MB          # 25% of the memory limit
effective_cache_size = 768MB    # 75% of the memory limit
work_mem = 16MB
maintenance_work_mem = 128MB
random_page_cost = 1.1          # SSD storage
```

### PostgreSQL Shared Memory (`/dev/shm`)

PostgreSQL keeps the shared state of parallel queries in `/dev/shm`: the hash table of a parallel hash join and the bitmap of a parallel bitmap scan. Docker gives a container 64 MB of `/dev/shm` by default, which is too small for large parallel hashes over the full CVE corpus. Those queries fail with `could not resize shared memory segment ... No space left on device`. `docker/compose.yml` therefore sets `shm_size: 256mb` on the Postgres service.

Pages in `/dev/shm` count against the container's memory limit while they are in use, so leave room for them beside `shared_buffers`. The overlay's 1 GB limit allows 256 MB of `shared_buffers` and 256 MB of `/dev/shm`. If you run PostgreSQL in your own container rather than from this Compose file, set the same size (`docker run --shm-size=256m`, or `shm_size` in your Compose file). A PostgreSQL outside a container uses the host's `/dev/shm` and needs no change.

## Monitoring

### Built-in Endpoints

| Endpoint | Purpose | Auth Required |
|----------|---------|---------------|
| `GET /healthz` | Liveness probe — always returns 200 if process is alive | No |
| `GET /readyz` | Readiness probe — checks DB connectivity and migration status | No |
| `GET /api/v1/admin/doctor` | Comprehensive health check | Site admin |

### Admin Endpoints from the Command Line

Endpoints under `/api/v1/admin` accept only the session of a signed-in site admin, never an API key. The session is the `access_token` cookie, so a command sends that cookie, and a `POST`, `PATCH` or `DELETE` needs the header `X-Requested-By: CVErt-Ops` as well:

1. Sign in to the web UI as a site admin.
2. Open the browser's developer tools and copy the value of the `access_token` cookie (in Chrome: Application > Cookies).
3. On your own computer, in bash or zsh, put it in a shell variable without writing it to the shell's history, then run the command:

   ```bash
   read -rs ACCESS_TOKEN   # paste the value, then press Enter
   curl -s -b "access_token=$ACCESS_TOKEN" https://your-domain.com/api/v1/admin/doctor
   ```

The cookie is valid for 15 minutes (10 when the browser uses device-bound sessions). After that a command answers 401: reload the web UI and copy the new value. Anyone who has the value acts as that admin until then, or until the admin's sessions are ended (a password change does that):

- Do not put it in a script, a ticket or a chat, and do not type it into the command itself, which would write it to the history.
- `curl` receives it as an argument, and on most systems every user of a machine can read the arguments of running programs. Do not run these commands on a machine you share with others.
- Run `unset ACCESS_TOKEN` when you are done, or close the shell.

On the server itself, `cvert-ops doctor` needs no session.

`POST /api/v1/admin/users/{user_id}/disable` ends an account's access at once, also when it is the only owner of an organization. The organization goes on working for its other members, but nobody can change its SSO, SCIM or MFA settings until the account is enabled again with `POST /api/v1/admin/users/{user_id}/enable`.

### Prometheus + Grafana

CVErt Ops exposes Prometheus metrics at `/metrics` on a separate port (`METRICS_PORT`, default 9090), with no authentication. In the Compose stack that port has no host mapping, so attach Prometheus to the stack's `cvert-public-net` network and scrape:

```yaml
scrape_configs:
  - job_name: cvertops   # the dashboards in deploy/grafana select this job
    static_configs:
      - targets: ['app:9090']
    metrics_path: /metrics
    scrape_interval: 15s
```

Key metrics to monitor:
- `cvertops_http_requests_total` — request count by status code
- `cvertops_http_request_duration_seconds` — request latency
- `cvertops_feed_fetch_duration_seconds` — feed ingestion timing
- `cvertops_feed_last_success_timestamp` and `cvertops_feed_interval_seconds` — when each feed last succeeded and how often it runs
- `cvertops_feed_records_left_out_total{feed, reason}` — records that runs left out and went on past: `refused` (the record's data cannot be stored), `unreadable` (the record's data cannot be read) or `malformed_id` (a custom feed's record with a malformed CVE ID)
- `cvertops_feed_consecutive_failures` and `cvertops_feed_paused` — how often each feed failed in a row, and whether a site admin has paused it
- `cvertops_notification_deliveries_total` — delivery success/failure counts

### Alerting Recommendations

| Condition | Threshold | Action |
|-----------|-----------|--------|
| `/readyz` returns non-200 | Any occurrence | Check database and migrations |
| Feed consecutive failures | > 5, unless a site admin paused the feed | Rule `FeedConsecutiveFailures` in `deploy/grafana/alerts.yml`. Check feed adapter logs, see [Feed Failure Runbook](runbooks/feed-failure.md) |
| Feed records left out | Any refused or unreadable record in the last day | Rule `FeedRecordsLeftOut` in `deploy/grafana/alerts.yml`, see [Records Left Out](runbooks/feed-failure.md#records-left-out) |
| Feed last success | Older than two of its intervals plus an hour | Rule `FeedStale` in `deploy/grafana/alerts.yml`, see [Feed Failure Runbook](runbooks/feed-failure.md) |
| Failed delivery count growing | > 10/hour | Check notification channels, see [Delivery Failure Runbook](runbooks/delivery-failure.md) |
| Disk usage | > 80% | Run retention cleanup, check `pg_dump` backups |
| Memory usage | > 85% of limit | Increase container memory limit |

### Log Aggregation

CVErt Ops outputs structured JSON logs (`LOG_FORMAT=json`). Ship to your log aggregator:

- **Docker logging drivers**: `json-file` (default), `syslog`, `fluentd`
- **Loki + Promtail**: Lightweight, pairs well with Grafana
- **ELK/OpenSearch**: Full-text search over logs

### SIEM Forwarding (syslog)

Security events (sign-in failures, lockouts, token reuse, MFA and admin actions) are written to the database:

- **What a signed-in person did** (every action of a site admin, completed sign-ins, changes to passwords, MFA, API keys and SCIM tokens) is stored before the request is answered, however many there are. If the database cannot store the event of a site admin's action, of an MFA reset or of a forced password reset, the action does not happen and the request gets 500. A configuration reload has already happened by then: its answer says that the event is missing. That event, or the event of any other action that could not be stored, is in the server log with all its details (`security event write failed`, level error), is still sent to syslog and is counted by `cvertops_security_events_write_failed_total`.
- **Everything else** (events that people who are not signed in can cause, and requests of identity providers) is stored in the background, at most 10 a minute for one event type and client address. Critical events (`auth.account_locked`, `auth.token_reuse_detected`, `auth.api_key_used_after_revocation`) have that limit for each account they name, and a queue of their own, so events about one account never displace those about another. Background writes use at most a quarter of `DB_MAX_CONNS`.
- **What was left out** is in the log too. Each minute in which events were not stored, because of a limit, a full queue or the database, ends with one event `security.events_left_out` per event type, whose details give the `event_type`, the `count` and the time `since` which it counts. `cvertops_security_events_dropped_total` counts the events left out by a limit or a full queue, `cvertops_security_events_write_failed_total` those the database did not store.

If an account has to be disabled while the database cannot store security events, do in the database what `POST /api/v1/admin/users/{user_id}/disable` does. Connect as the user that runs migrations:

```sql
BEGIN;
UPDATE users SET disabled_at = now(), token_version = token_version + 1 WHERE id = '<user id>' AND disabled_at IS NULL;
DELETE FROM mfa_challenges WHERE user_id = '<user id>' AND challenge_type = 'remember_device';
UPDATE password_reset_tokens SET used_at = now() WHERE user_id = '<user id>' AND used_at IS NULL;
COMMIT;
```

The security event log then has no entry for it: note who did it, when and why.

`serve` also forwards the same events to a syslog collector when `SIEM_SYSLOG_ADDR` is set:

| Setting | Value |
|---------|-------|
| `SIEM_SYSLOG_ADDR` | `udp://host:port` or `tcp://host:port`; empty turns forwarding off |
| `SIEM_SYSLOG_FORMAT` | `json` (default) or `cef` |

- **Header.** Every message, JSON or CEF, starts with an RFC 5424 header: priority (facility 10; severity critical, warning or informational), version 1, a UTC timestamp, the host name, `cvert-ops` and the process ID.
- **Framing.** Over TCP each message ends with a line feed (`LF`): the non-transparent framing of RFC 6587 §3.4.2, not octet counting. rsyslog, Splunk TCP inputs and line-based collectors read it without extra configuration; syslog-ng's `network()` driver needs `flags(syslog-protocol)` to parse the header. A message never contains a line feed itself: JSON and CEF both escape newlines, and CEF messages have other control characters replaced by spaces. Over UDP each datagram is one message.
- **Content.** Both formats carry the event type, severity, client address, email, user ID, organization ID and the event's details. CEF puts them in `src`, `suser`, `suid`, `cs1` (label `org_id`) and `cs2` (label `details`, a JSON object). Details longer than 1,000 bytes, such as a very long API key name, are replaced by a note, so that the message still fits a datagram; the database has them in full.
- **No encryption.** The stream is plain text. Send it to a collector on the same private network, or to a local relay that forwards it over TLS.
- **When the collector is down.** Up to 1,000 events wait in memory while the server reconnects (after 250 ms at first, then at growing intervals of up to 30 seconds), and are sent in order once the collector is back. Further events are not forwarded. At shutdown the server spends up to 3 seconds sending what is queued. Requests never wait for the collector.
- **Lost events.** `cvertops_security_events_syslog_dropped_total` counts events that were not forwarded, and the server log records them; alert on any increase. Syslog over UDP or plain TCP has no acknowledgements, so events in flight when a collector dies can be lost without being counted. They are still in the database (`GET /api/v1/admin/security-events`).
- **Changing it.** Both settings can be reloaded without a restart: set them in the secrets file (`CVERTOPS_SECRETS_FILE`) and reload, as the [secret rotation runbook](runbooks/secret-rotation.md) describes. The previous collector gets up to 3 seconds to take the events already queued for it; what it does not take is counted and logged as lost. Change the environment as well, because a restart reads only that.

## Single Sign-On for an Organization

An organization's owner sets up its connection on the **Single Sign-On** page of the web application. It shows two redirect URIs to register at the organization's identity provider, also before the connection exists:

- Sign-in: `https://your-domain.com/api/v1/auth/oidc/<organization ID>/callback`
- Linking accounts: `https://your-domain.com/api/v1/auth/oidc/<organization ID>/link-callback`

Register both, exactly as shown and without a wildcard. They stay the same when the connection is deleted and created again. They are built from `EXTERNAL_URL`, so that setting must be the address people open.

- If the provider names its issuer in its answer (the `iss` parameter), it must be exactly the connection's issuer URL, with the same letter case and the same or no trailing slash. Otherwise the sign-in ends with an error page, and the server logs `oidc callback: issuer of the answer` with both values.
- Only active members of the organization can sign in through its connection. A member links their account first, on the page the settings show.
- Removing a member removes their links to the connection, and deleting the connection removes everyone's. They link again after they join again or after a connection is created. A deactivated member's link stays and works again when they are reactivated.

## Security Checklist

- [ ] `COOKIE_SECURE=true` — HTTPS-only cookies
- [ ] `JWT_SECRET` — unique, random, ≥32 bytes
- [ ] `SSO_ENCRYPTION_KEY` — unique and random (`openssl rand -hex 32`), stored with your other secrets; it encrypts SSO client secrets, TOTP secrets and webhook signing secrets, and `serve` and `worker` refuse to start without it
- [ ] `REGISTRATION_MODE=invite-only` — prevent open registration
- [ ] TLS termination configured — no plaintext HTTP in production
- [ ] `TRUSTED_PROXIES` — set to your reverse proxy CIDR
- [ ] `POSTGRES_PASSWORD` and `APP_DB_PASSWORD` — each random and unique (`openssl rand -hex 32`); changing one later follows the [app database password runbook](runbooks/app-db-password.md)
- [ ] Firewall — only expose ports 80/443 (Caddy) publicly
- [ ] Metrics endpoint — not publicly accessible (internal network only)
- [ ] Regular backups tested — verify restore procedure works

## Next Steps

- [TLS Configuration](tls.md) — detailed TLS setup
- [Upgrading](upgrading.md) — version upgrade procedures
- [Runbooks](runbooks/) — operational procedures
