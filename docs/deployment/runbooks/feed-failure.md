# Runbook: Feed Adapter Failure

## Symptoms

- Admin dashboard shows feeds with `consecutive_failures > 0`
- Feed status page shows "Failing" badge
- The alert `FeedConsecutiveFailures` fires, or `cvert-ops doctor` reports "feeds with persistent failures": the feed failed more than 5 times in a row
- CVE data not updating (stale `last_success_at`, alert `FeedStale` or `FeedNeverSucceeded`)
- The `cvertops_feed_errors_total` metric grows
- The alert `FeedRecordsLeftOut` fires: runs succeed but leave out records (see [Records Left Out](#records-left-out))

After each failure the server waits longer before the next run, from 1 minute up to 8.5 hours, and at least as long as the source asks. That is not a pause: the feed stays "Failing" and the alert keeps firing until a run succeeds. A run that stored some records before it failed counts as the first failure, because the next run continues where it stopped. So a feed whose first import is interrupted again and again shows one failure and waits 1 minute each time.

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
| `the source is busy: HTTP 429`, also 502, 503 or 504 | The upstream rate limit is exceeded, or the source is overloaded. The run had already waited and tried again up to three times. What it read before is stored | Nothing: the next run continues there. For NVD, check that `NVD_API_KEY` is set. Another program that uses the source from the same address can count towards the same limit |
| `timeout` | Upstream server slow/down | Check upstream status page; increase timeout if persistent |
| `connection refused` | Network/DNS issue | Check DNS resolution and outbound connectivity |
| `403 Forbidden` | API key invalid or expired | Rotate API key in `.env` |
| `JSON decode error` | Upstream response format changed | Check for application updates; report issue |
| `N records cannot be stored and M were stored`, or `cannot be read`, or `cannot be read or stored` | More records were left out than a run may leave out | See [Records Left Out](#records-left-out) |
| `cannot be read to its end` | The source sent malformed JSON. The records before it are stored | The next run reads the page again. If it repeats, report it to the source |
| `the archive holds no records`, `no complete vulnerabilities array`, `the document lists no vulnerabilities`, `the file has no rows of scores` | The source answered with something else, or has changed its format | Check the source's status page; check for application updates; report issue |
| `response body exceeds the size limit` | The source sends more in one response than the feed reads. Every run ends there, and the records behind it are not read | Check for application updates; report issue |
| `has nothing at the root path`, `the value at the root path "…" is not an array`, `none of the N index entries can be used` | The configuration of a custom feed does not match what the source sends | Compare `mapping.root`, or the index type and `csaf.document_prefix`, with a response of the source |
| `epss: N rows could not be used` | The EPSS file holds more than 10 unusable rows. When all of them have a malformed CVE ID, the other scores are applied, and the feed only shows as failing. Otherwise the run stopped at the eleventh | The warnings that start with `epss:` name the first of them; check for application updates; report issue |

### 4. Check Upstream Status

- **NVD:** https://nvd.nist.gov/
- **MITRE CVE:** https://www.cve.org/
- **GitHub Advisories:** https://github.com/advisories
- **EPSS:** https://www.first.org/epss/

### Records Left Out

A record whose own data cannot be read or stored does not stop its feed: the run leaves it out, stores the others and succeeds. The fetch log of such a run says how many it left out, for example "1 record left out: its data cannot be stored" or "its data cannot be read", in the admin UI and in `error_summary` of the API. A run that failed for another reason says it after that reason.

Find the records in the server log. Each warning has the feed, the reason, and the start of the record's ID or of its name in the archive. A record that cannot be read may have neither:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env logs app --since 24h | grep -E "feed record left out|skipping (unreadable|malformed record)"
```

- **A few records:** the source probably sent a bad value. Report it to the source. The record is missing here, or stays as it was last stored. A feed that sends all its records every time tries it again on each run, and the warning and the alert repeat until the source corrects it. Other feeds try it again when the source next changes the record.
- **More than 10 in one run, or more than were stored:** the run fails, because this points at a defect in CVErt Ops, or at a format that the source has changed. No record is lost: the cursor stays at or before the first of them, and each later run tries them again. Check for application updates and report the reason from the log. The run after the repair stores the records. A small feed whose source keeps more bad records than good ones fails too: its good records are stored, and it succeeds again once the source corrects the others or sends more good ones.
- **"malformed CVE ID"** in the summary of a custom feed: the field mapped to `cve_id` held something else. The warning "records with a malformed CVE ID left out" shows up to five of the values for each page. This is normal for a source that lists other advisories in the same field, and it neither fails a run nor alerts. If every record is left out, check the mapping.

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

This runs the feed at once, even while it waits after a failure, and does not repeat a run that fails. It also runs a paused feed once, and leaves it paused. A first load that needs more than one 10-minute job continues only when you trigger it again or resume the feed.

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
- Load `deploy/grafana/alerts.yml` into Prometheus: `FeedConsecutiveFailures` fires at more than 5 failures in a row (`cvertops_feed_consecutive_failures`), `FeedRecordsLeftOut` when a run left out records that cannot be stored
- Check feed status after each application upgrade
