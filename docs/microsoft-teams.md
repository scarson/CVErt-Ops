# Notifications in Microsoft Teams

CVErt Ops posts alerts, resolutions and digests to a Teams channel or chat through a workflow: the Workflows app in Teams (Power Automate) gives you a webhook URL, and a CVErt Ops webhook channel with `format` `teams` sends Adaptive Cards to it.

The older Office 365 connectors ("Incoming Webhook") do not work: Microsoft [retired them in May 2026](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook).

## 1. Create the workflow

1. In Teams, select **More options (...)** next to the channel, then **Workflows**.
2. Select the template **Send webhook alerts to a channel**, choose the team and channel, and select **Save**.
3. Check that the workflow's trigger, **When a Teams webhook request is received**, can be triggered by **Anyone**. The templates differ in this. The other options need a Microsoft sign-in token, which CVErt Ops does not send.
4. Copy the webhook URL.

The URL is a secret: whoever has it can post to the channel. CVErt Ops shows it only as `https://<host>/***` after you save it.

Microsoft's own steps: [Create webhooks using Workflows](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook#create-webhooks-using-workflows).

## 2. Create the channel in CVErt Ops

In the web UI, as an admin or owner: open **Channels**, select **New channel**, enter a name, keep the type **Webhook**, enter the workflow's webhook URL and choose the format **Microsoft Teams**.

Through the API, `POST /api/v1/orgs/{org_id}/channels`:

```json
{
  "name": "Security team",
  "type": "webhook",
  "config": {
    "url": "<the workflow's webhook URL>",
    "format": "teams"
  }
}
```

- `format` is required for these URLs. A workflow of your own that reads the CVErt Ops JSON body uses `json`.
- Do not set an `Authorization` header in `custom_headers`: Microsoft refuses a request that carries one when the trigger accepts Anyone.

Then bind the channel to alert rules or reports, as any other channel.

## 3. Test it

**Send test notification** on the channel's page, or `POST /api/v1/orgs/{org_id}/channels/{id}/test`, sends one card. **Look in Teams for it.** Microsoft answers before the workflow posts, so `"success": true` means only that the request was accepted. The same is true of every delivery to Teams that CVErt Ops lists as `succeeded` ("Delivered" in the web UI).

## If a message does not appear

Open the workflow in the Workflows app or in Power Automate and read its run history. A failed run says why. CVErt Ops cannot see these failures.

| Cause | What to know |
|---|---|
| The workflow is off, or its owner has left | A workflow [belongs to a user](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using), not to the team, and can stop when that account goes. Add a co-owner. |
| The workflow was not used for a long time | Power Automate [might turn off](https://learn.microsoft.com/en-us/power-automate/limits-and-config) a flow that is not triggered for 90 days, and turns off one that fails continuously for 14 days. A digest report bound to the channel with `send_on_empty` on triggers it at every run, also when there is nothing to report. |
| Too many messages | The step that posts the card allows [25 posts per 300 seconds](https://learn.microsoft.com/en-us/connectors/teams/) for each Teams connection. A webhook on a channel may also be limited to [100 posts per hour, 150 per 2 hours and 1,800 per day](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using#rate-limiting-for-connectors); Microsoft does not say whether that applies to workflows. CVErt Ops sends one message per 50 seconds to each URL, which keeps within all of these. Workflows that use the same connection or post to the same channel share the limits, and so do several CVErt Ops processes that deliver notifications (`serve` and `worker`): run one of them. |
| A government cloud tenant | The Flow bot, which posts the card, is [not supported](https://learn.microsoft.com/en-us/connectors/teams/) in GCC, GCC High and DoD. |

## What the messages hold

- At most 10 CVEs per message. An alert with more is sent as several messages, 50 to 55 seconds apart, each marked "Message k of n". An alert of 500 CVEs takes about 45 minutes. All alerts and digests to one URL share this pace, so bind only the rules you need in Teams, and use a second workflow and Teams channel for urgent ones.
- A digest shows the first 25 CVEs and says how many more there are.
- Each CVE has its ID, severity, CVSS v3 and EPSS scores, exploit and CISA KEV markers, and the start of its description. The ID links to CVErt Ops when `EXTERNAL_URL` is set.
- Text from vulnerability feeds is sent as plain text, never as a link or a mention. Do not trust a web address in a description because CVErt Ops shows it.

The messages carry the same signature headers as other webhooks. Workflows ignores them.
