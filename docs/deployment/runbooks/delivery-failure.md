# Runbook: Notification Delivery Failure

## Symptoms

- Admin dashboard shows failed delivery count > 0
- Delivery status page shows deliveries with `failed` status
- Users report not receiving notifications
- `cvertops_notification_deliveries_total` metric increasing with `status` `failure` (an attempt that failed) or `exhausted` (no attempts left)

## Diagnosis

### 1. Check Failed Deliveries

**Via admin UI:** Navigate to `/admin/deliveries` — filter by "Failed" status to see error details.

**Via API** (`ACCESS_TOKEN`: see [Admin Endpoints from the Command Line](../production.md#admin-endpoints-from-the-command-line)):

```bash
curl -s -b "access_token=$ACCESS_TOKEN" \
  "https://your-domain.com/api/v1/admin/deliveries?status=failed&limit=20" | jq '.items[]'
```

### 2. Check the Last Error

Each failed delivery includes a `last_error` field. Common errors:

| Error | Cause | Fix |
|-------|-------|-----|
| `connection refused` | Webhook endpoint unreachable | Verify the channel URL is correct and reachable |
| `timeout` | Webhook endpoint too slow | Endpoint must respond within 10 seconds |
| `403`/`401` | Authentication failure | Check webhook secret/token configuration |
| `ip: … not found in allowlist` or `port: … not found in allowlist` | SSRF protection: the URL resolves to a private/internal address or uses a port other than 80/443 | Use a publicly routable URL, or, for a self-hosted receiver, list its host in `WEBHOOK_PRIVATE_HOSTS` with its network in `WEBHOOK_PRIVATE_CIDRS` (and any port in `WEBHOOK_PRIVATE_PORTS`); see `.env.example`. Saving a channel already refuses a port or IP address that is never allowed, so look first at what the host name resolves to, and at whether these settings changed after the channel was saved |
| `delivery failed; the cause is recorded for the instance operator` | What org users see (org delivery list and channel test) for any failure before the receiver answered, so they cannot map internal addresses | Find the delivery in `/admin/deliveries`, whose `last_error` has the full cause. Channel test failures are in the server log as `channel test webhook failed` |
| `channel lookup failed` with nothing after it | The channel was deleted while the delivery was queued | None: nothing is sent to a deleted channel |
| `channel lookup failed: …`, `rule name lookup failed: …`, `report name lookup failed: …` or `organization lookup failed: …` | The worker's database read before the send failed on the last attempt; the rest of the text is the database's error | Fix the database error, then retry |
| `max attempts exceeded` | Delivery exhausted all retries | Fix the underlying issue, then retry |
| `the mail server refused N of M recipients: …` | The mail server refused these addresses for good, for example because a mailbox does not exist. The others have the message, and the delivery is `succeeded`, unless the text says otherwise | Correct the channel's recipients. In `/admin/deliveries`, `last_error` also has the mail server's answers |
| `the message has not reached N of M recipients: …` | The mail server deferred these addresses (a full mailbox, greylisting), or the connection to it failed. While the delivery is `pending`, it is tried again for them only | See the mail server's answers in `/admin/deliveries` |
| `no mail server is configured on this instance (SMTP_HOST is not set)` | An email channel on an instance without a mail server | Set `SMTP_HOST` and the other SMTP settings, then retry |
| `email send: …` | The mail server could not be reached, or refused the sign-in, the sender or the message | Check SMTP credentials and server connectivity |
| `email send: message: … i/o timeout` or `… EOF` | The mail server had the whole message and did not answer within 30 seconds, or closed the connection. It may have delivered the message, and the next attempt sends it again | If recipients get an email more than once, see what makes the server slow to answer, such as a content filter |

### 3. Check SMTP Configuration

For email notification failures:

```bash
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env exec app /cvert-ops doctor
```

The line `smtp_connectivity` says whether the app's container can open a connection to `SMTP_HOST` and `SMTP_PORT`, and the reason if it cannot. It does not sign in or send a message. "SMTP not configured — skipped" means that `SMTP_HOST` is unset or empty: the instance sends no email.

Verify `.env` settings:
- `SMTP_HOST`, `SMTP_PORT` — correct server and port
- `SMTP_USERNAME`, `SMTP_PASSWORD` — valid credentials
- `SMTP_TLS` — matches server requirements

## Recovery

### Retry a Single Delivery

```bash
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://your-domain.com/api/v1/admin/deliveries/{delivery_id}/retry
```

Returns `409` if the delivery is already in progress (not retryable).

### Bulk Retry All Failed

**Via admin UI:** Click "Retry All Failed" on the deliveries page.

**Via API:**

```bash
curl -X POST -b "access_token=$ACCESS_TOKEN" -H "X-Requested-By: CVErt-Ops" \
  https://your-domain.com/api/v1/admin/deliveries/retry-failed
```

Returns `{"rows_affected": N}` with the count of deliveries re-queued.

### Fix and Retry

1. Identify the root cause from the `last_error`
2. Fix the issue (update channel config, fix SMTP, etc.)
3. Retry the failed deliveries

## Prevention

- Test notification channels after creation (send a test notification)
- Monitor the failed delivery count — alert if growing
- Ensure webhook endpoints respond within 10 seconds
- Use reliable SMTP providers for email notifications
- Review delivery failure trends in the admin dashboard
