<!-- ABOUTME: The notification channels bound to an alert rule or a report. -->
<!-- ABOUTME: Those who may edit get a checkbox per channel; each change is sent at once, with its error at the row. -->

<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PageState from '@/components/PageState.vue'
import { Badge } from '@/components/ui/badge'
import { useOrgResource, type ApiResult } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { channelDestination, channelTypeLabel } from '@/lib/channels'
import { rememberFocus } from '@/lib/focus'

type ChannelEntry = components['schemas']['ChannelEntry']

interface Row {
  orgId: string
  recordId: string
  channel: ChannelEntry
  bound: boolean
  busy: boolean
  error: string
}

const props = defineProps<{
  resource: 'alert-rules' | 'reports'
  id: string
  canEdit: boolean
  emptyWarning: string
}>()

function getBound(orgId: string, id: string, signal: AbortSignal) {
  const params = { path: { org_id: orgId, id } }
  return props.resource === 'alert-rules'
    ? client.GET('/orgs/{org_id}/alert-rules/{id}/channels', { params, signal })
    : client.GET('/orgs/{org_id}/reports/{id}/channels', { params, signal })
}

function sendBinding(row: Row, bound: boolean) {
  const params = { path: { org_id: row.orgId, id: row.recordId, channel_id: row.channel.id } }
  if (props.resource === 'alert-rules') {
    const path = '/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}'
    return bound ? client.PUT(path, { params }) : client.DELETE(path, { params })
  }
  const path = '/orgs/{org_id}/reports/{id}/channels/{channel_id}'
  return bound ? client.PUT(path, { params }) : client.DELETE(path, { params })
}

async function loadRows(orgId: string, signal: AbortSignal): Promise<ApiResult<Row[]>> {
  const recordId = props.id
  // Those who may not edit see only the bound channels.
  const boundRequest = getBound(orgId, recordId, signal)
  const [all, bound] = await Promise.all([
    props.canEdit
      ? client.GET('/orgs/{org_id}/channels', { params: { path: { org_id: orgId } }, signal })
      : boundRequest,
    boundRequest,
  ])
  if (!all.data) return all
  if (!bound.data) return bound
  const boundIds = new Set(bound.data.items.map((c) => c.id))
  const rows = all.data.items.map((channel) =>
    reactive({ orgId, recordId, channel, bound: boundIds.has(channel.id), busy: false, error: '' }),
  )
  return { data: rows, response: all.response }
}

const { data, status, message, reload } = useOrgResource(loadRows, {
  fallback: 'Failed to load channels. Please try again.',
  // The record belongs to the org that was active, so there is nothing to load for the other.
  onOrgChange: () => {},
})

watch([() => props.id, () => props.canEdit], reload)

const rows = computed(() => data.value ?? [])
const boundRows = computed(() => rows.value.filter((row) => row.bound))

async function toggle(row: Row, event: Event) {
  if (row.busy) return
  const bound = (event.target as HTMLInputElement).checked
  const returnFocus = rememberFocus()
  row.bound = bound
  row.busy = true
  row.error = ''

  const fallback = `Could not ${bound ? 'add' : 'remove'} the channel. Please try again.`
  try {
    const { error, response } = await sendBinding(row, bound)
    // The DELETE for a rule answers 404 when the binding is already gone.
    const removed = !bound && response.status === 404
    if (!response.ok && !removed) row.error = problemMessage(error, fallback)
  } catch {
    row.error = fallback
  }
  if (row.error) row.bound = !bound
  row.busy = false
  await returnFocus()
}
</script>

<template>
  <PageState :status="status" :message="message" loading-text="Loading channels..." @retry="reload">
    <div class="space-y-3">
      <p v-if="boundRows.length === 0" class="text-sm text-muted-foreground" data-testid="no-channels-bound">
        {{ emptyWarning }}
      </p>
      <p v-if="canEdit && rows.length === 0" class="text-sm">
        This organization has no notification channels.
        <RouterLink to="/settings/channels" class="underline underline-offset-4">Go to channels</RouterLink>
      </p>

      <ul class="space-y-2">
        <li v-for="row in canEdit ? rows : boundRows" :key="row.channel.id">
          <div class="flex items-center gap-2 text-sm">
            <input
              v-if="canEdit"
              :id="`channel-${row.channel.id}`"
              type="checkbox"
              class="size-4 shrink-0 accent-primary"
              :aria-labelledby="`channel-name-${row.channel.id} channel-type-${row.channel.id}`"
              :data-testid="`bind-channel-${row.channel.id}`"
              :checked="row.bound"
              :disabled="row.busy"
              @change="toggle(row, $event)"
            />
            <div class="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
              <RouterLink
                :id="`channel-name-${row.channel.id}`"
                :to="`/settings/channels/${row.channel.id}`"
                class="min-w-0 font-medium wrap-anywhere underline underline-offset-4"
              >
                {{ row.channel.name }}
              </RouterLink>
              <component
                :is="canEdit ? 'label' : 'span'"
                :for="canEdit ? `channel-${row.channel.id}` : undefined"
                class="flex max-w-full min-w-0 items-center gap-2"
              >
                <Badge :id="`channel-type-${row.channel.id}`" variant="outline">{{ channelTypeLabel(row.channel) }}</Badge>
                <span class="min-w-0 truncate text-muted-foreground">{{ channelDestination(row.channel) }}</span>
              </component>
            </div>
          </div>
          <p
            v-if="row.error"
            class="ml-6 text-sm text-destructive"
            role="alert"
            :data-testid="`bind-error-${row.channel.id}`"
          >
            {{ row.error }}
          </p>
        </li>
      </ul>
    </div>
  </PageState>
</template>
