# Runbook: Feed Adapter Failure

## Symptoms

- Admin dashboard shows feeds with `consecutive_failures > 0`
- Feed status page shows "Failing" badge
- The alert `FeedConsecutiveFailures` fires, or `cvert-ops doctor` reports "feeds with persistent failures": the feed failed more than 5 times in a row
- CVE data not updating (stale `last_success_at`, alert `FeedStale` or `FeedNeverSucceeded`)
- The `cvertops_feed_errors_total` metric grows

After each failure the server waits longer before the next run, up to 8.5 hours. That is not a pause: the feed stays "Failing" and the alert keeps firing until a run succeeds.

## Diagnosis

### 1. Check Feed Status

**Via admin UI:** Navigate to `/admin/feeds` — shows status, failure count, and last error for each feed.

**Via API** (`ACCESS_TOKEN`: see [Admin Endpoints from the Command Line](../production.md#admin-endpoints-from-the-command-line)):

```bash
curl -s -b "access_token=$ACCESS_TOKEN" \
  https://your-domain.com/api/v1/admin/feeds | jq '.items[] | select(.consecutive_failures > 0)'
```

### 2. Check Recent Logs

Expand the failing feed in the admin UI to see recent fetch logs with error details.

**Via container logs:**

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env logs app --since 1h | grep -i "feed"
```

### 3. Common Causes

| Error | Cause | Fix |
|-------|-------|-----|
| `429 Too Many Requests` | Upstream rate limit exceeded | Wait for backoff to expire; check `NVD_API_KEY` is set |
| `timeout` | Upstream server slow/down | Check upstream status page; increase timeout if persistent |
| `connection refused` | Network/DNS issue | Check DNS resolution and outbound connectivity |
| `403 Forbidden` | API key invalid or expired | Rotate API key in `.env` |
| `JSON decode error` | Upstream response format changed | Check for application updates; report issue |

### 4. Check Upstream Status

- **NVD:** https://nvd.nist.gov/
- **MITRE CVE:** https://www.cve.org/
- **GitHub Advisories:** https://github.com/advisories
- **EPSS:** https://www.first.org/epss/

## Recovery

### Pause a Feed That Cannot Work for Now

Only a site admin pauses a feed; the server never does. A paused feed does not run, and neither the alert rules nor the doctor report it as a problem. It stays visible, with its failures, as "Paused" on the feed status page, on the Feed Health dashboard (`cvertops_feed_paused`) and in the doctor's message.

A feed whose preset or feed file is gone does not run either. Its stored state stays: the doctor names it as "not configured", and nothing else reports it. A feed file that no longer loads leaves its feed in the same state, with "invalid feed config" in the server log; check the file with `cvert-ops validate-feeds`.

```bash
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://your-domain.com/api/v1/admin/feeds/{feed_name}/pause
```

### Resume a Paused Feed

A resumed feed that had failed more than 5 times in a row alerts again until a run succeeds.

```bash
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://your-domain.com/api/v1/admin/feeds/{feed_name}/resume
```

### Trigger a Manual Fetch

This also runs a paused feed once, and leaves it paused. A first load that needs more than one 10-minute job continues only when you trigger it again or resume the feed.

```bash
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://your-domain.com/api/v1/admin/feeds/{feed_name}/run
```

### Restart the Application

If feeds are stuck (not making progress despite no errors):

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env restart app
```

## Prevention

- Set `NVD_API_KEY` for higher NVD rate limits
- Load `deploy/grafana/alerts.yml` into Prometheus: `FeedConsecutiveFailures` fires at more than 5 failures in a row (`cvertops_feed_consecutive_failures`)
- Check feed status after each application upgrade
