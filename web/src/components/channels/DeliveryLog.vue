<!-- ABOUTME: Deliveries of one channel, or of every channel with filters kept in the URL. -->
<!-- ABOUTME: A row opens to its payload; admins can send a failed delivery again. -->

<script setup lang="ts">
import { computed, nextTick, reactive, ref, useId, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { ChevronDown, ChevronRight } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import PageState from '@/components/PageState.vue'
import PagerButtons from '@/components/PagerButtons.vue'
import DeliveryPayload from './DeliveryPayload.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import { usePagination } from '@/composables/usePagination'
import client from '@/lib/api/client'
import { PROBLEM_RATE_LIMITED, problemMessage, problemType } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { formatDateTime } from '@/lib/dates'
import { rememberFocus } from '@/lib/focus'
import { useAuthStore } from '@/stores/auth'

type DeliveryEntry = components['schemas']['DeliveryEntry']
type DeliveryStatus = DeliveryEntry['status']

const KIND_LABELS: Record<DeliveryEntry['kind'], string> = {
  alert: 'Alert',
  digest: 'Digest',
  resolution: 'Resolution',
}

const STATUS_LABELS: Record<DeliveryStatus, string> = {
  pending: 'Pending',
  processing: 'Sending',
  succeeded: 'Delivered',
  failed: 'Failed',
  cancelled: 'Cancelled',
}

const PAGE_LIMIT = 50

const props = defineProps<{
  /** Shows only this channel's deliveries, with no channel column and nothing in the URL. */
  channelId?: string
}>()

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const { atLeast } = useOrgRole()
const { cursor, hasPrev, hasNext, setNextCursor, goNext, goPrev, reset } = usePagination()

const id = useId()

function toStatus(value: unknown): DeliveryStatus | '' {
  return typeof value === 'string' && Object.hasOwn(STATUS_LABELS, value) ? (value as DeliveryStatus) : ''
}

const channelStatus = ref<DeliveryStatus | ''>('')
const statusFilter = computed(() =>
  props.channelId ? channelStatus.value : toStatus(route.query.status),
)
const channelFilter = computed(() => {
  if (props.channelId) return props.channelId
  return typeof route.query.channel === 'string' ? route.query.channel : ''
})
const isFiltered = computed(
  () => statusFilter.value !== '' || (!props.channelId && channelFilter.value !== ''),
)

function setStatusFilter(value: DeliveryStatus | '') {
  if (props.channelId) channelStatus.value = value
  else void router.push({ query: { ...route.query, status: value || undefined } })
}

function setChannelFilter(value: string) {
  void router.push({ query: { ...route.query, channel: value || undefined } })
}

function clearFilters() {
  if (props.channelId) channelStatus.value = ''
  else void router.push({ query: { ...route.query, status: undefined, channel: undefined } })
  document.getElementById(`${id}-status`)?.focus()
}

const { data, status, message, stale, reload, refresh } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/deliveries', {
      params: {
        path: { org_id: orgId },
        query: {
          channel_id: channelFilter.value || undefined,
          status: statusFilter.value || undefined,
          cursor: cursor.value ?? undefined,
          limit: PAGE_LIMIT,
        },
      },
      signal,
    }),
  {
    fallback: 'Failed to load deliveries. Please try again.',
    onOrgChange: () => {
      // The channel belongs to the org that was active, and its page goes to the list.
      if (props.channelId) return
      reset()
      // Leaving the channel out of the URL changes a filter, which loads the list.
      if (channelFilter.value) void router.replace({ query: { ...route.query, channel: undefined } })
      else load()
    },
  },
)

watch(data, (page) => setNextCursor(page?.next_cursor))

// Runs after rendering: leaving the page also changes the query, and removes this component.
watch(
  [statusFilter, channelFilter],
  () => {
    reset()
    load()
  },
  { flush: 'post' },
)

// The outcome of sending again, while the page it concerns is on screen.
const sendStatus = ref('')

function load() {
  sendStatus.value = ''
  void reload()
}

const deliveries = computed(() => data.value?.items ?? [])
const isRefused = computed(() => !['loading', 'ready', 'error'].includes(status.value))

function nextPage() {
  goNext()
  load()
}

function prevPage() {
  goPrev()
  load()
}

// ── Channel names ────────────────────────────────────────────────

const {
  data: channelList,
  status: channelsStatus,
  reload: reloadChannels,
} = useOrgResource(
  (orgId, signal) =>
    props.channelId
      ? null
      : client.GET('/orgs/{org_id}/channels', { params: { path: { org_id: orgId } }, signal }),
  { fallback: '' },
)

const channels = computed(() => channelList.value?.items ?? [])
const channelNames = computed(() => new Map(channels.value.map((c) => [c.id, c.name])))
// On a channel's page the names are not loaded, and the channel is there.
function isDeleted(channelId: string): boolean {
  return !props.channelId && channelsStatus.value === 'ready' && !channelNames.value.has(channelId)
}
const filterIsUnlisted = computed(
  () => channelFilter.value !== '' && !channelNames.value.has(channelFilter.value),
)

// ── Payloads ─────────────────────────────────────────────────────

const opened = reactive(new Set<string>())

function toggle(deliveryId: string) {
  if (!opened.delete(deliveryId)) opened.add(deliveryId)
}

const columnCount = computed(() => (props.channelId ? 8 : 9))

// ── Sending again ────────────────────────────────────────────────

const sending = reactive(new Set<string>())
const sendErrors = reactive(new Map<string, string>())
// The version of each delivery that was sent again. While the list still shows that version,
// because it could not be refreshed, the delivery is not offered a second time.
const sentVersions = reactive(new Map<string, string>())

function canSendAgain(delivery: DeliveryEntry): boolean {
  if (!atLeast('admin') || delivery.status !== 'failed' || isDeleted(delivery.channel_id)) return false
  return sentVersions.get(delivery.id) !== delivery.updated_at
}

function sendFailure(error: unknown, response: Response, fallback: string): string {
  if (response.status === 429 && problemType(error) !== PROBLEM_RATE_LIMITED) {
    return 'At most 10 deliveries per hour can be sent again. Try again later.'
  }
  return problemMessage(error, fallback)
}

async function sendAgain(delivery: DeliveryEntry) {
  if (sending.has(delivery.id)) return
  const returnFocus = rememberFocus()
  const fallback = 'Could not send the delivery again. Please try again.'
  sending.add(delivery.id)
  sendErrors.delete(delivery.id)
  sendStatus.value = ''

  let failure = ''
  try {
    const { error, response } = await client.POST('/orgs/{org_id}/deliveries/{id}/replay', {
      params: { path: { org_id: delivery.org_id, id: delivery.id } },
    })
    if (!response.ok) failure = sendFailure(error, response, fallback)
  } catch {
    failure = fallback
  }

  if (failure) {
    sendErrors.set(delivery.id, failure)
    sending.delete(delivery.id)
    await returnFocus()
    return
  }
  // The log shows the deliveries of another org.
  if (auth.activeOrgId !== delivery.org_id) {
    sending.delete(delivery.id)
    return
  }
  sentVersions.set(delivery.id, delivery.updated_at)
  sendStatus.value = 'The delivery is queued to be sent again.'
  await refresh()
  sending.delete(delivery.id)
  await nextTick()
  if (document.activeElement === document.body) {
    const row = document.getElementById(`${id}-toggle-${delivery.id}`)
    ;(row ?? document.getElementById(`${id}-status`))?.focus()
  }
}
</script>

<template>
  <div class="space-y-4">
    <div v-if="!isRefused" class="flex flex-col gap-3 sm:flex-row sm:items-end">
      <div class="space-y-1.5 sm:w-48">
        <label :for="`${id}-status`" class="block text-sm font-medium">Status</label>
        <NativeSelect
          :id="`${id}-status`"
          :model-value="statusFilter"
          data-testid="status-filter"
          @update:model-value="setStatusFilter(toStatus($event))"
        >
          <option value="">All</option>
          <option v-for="(label, value) in STATUS_LABELS" :key="value" :value="value">{{ label }}</option>
        </NativeSelect>
      </div>
      <div v-if="!channelId" class="space-y-1.5 sm:w-64">
        <label :for="`${id}-channel`" class="block text-sm font-medium">Channel</label>
        <NativeSelect
          :id="`${id}-channel`"
          :model-value="channelFilter"
          data-testid="channel-filter"
          @update:model-value="setChannelFilter($event ?? '')"
        >
          <option value="">All</option>
          <option v-for="channel in channels" :key="channel.id" :value="channel.id">{{ channel.name }}</option>
          <option v-if="filterIsUnlisted" :value="channelFilter">
            {{ channelsStatus === 'ready' ? 'Deleted channel' : 'One channel' }}
          </option>
        </NativeSelect>
      </div>
    </div>

    <div
      v-if="!isRefused && channelsStatus === 'error'"
      class="flex flex-wrap items-center gap-3 text-sm"
      data-testid="channels-error"
    >
      <p class="text-destructive" role="alert">Channel names could not be loaded.</p>
      <Button type="button" variant="outline" size="sm" data-testid="retry-channels" @click="reloadChannels">
        Load channel names again
      </Button>
    </div>

    <p role="status" class="text-sm" :class="{ 'sr-only': !sendStatus }" data-testid="replay-status">{{ sendStatus }}</p>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      loading-text="Loading deliveries..."
      :empty="deliveries.length === 0"
      @retry="reload"
    >
      <template #empty>
        <EmptyState
          v-if="isFiltered"
          title="No deliveries match"
          description="No delivery has the chosen status and channel."
        >
          <template #action>
            <Button type="button" variant="outline" data-testid="clear-filters" @click="clearFilters">
              Show all deliveries
            </Button>
          </template>
        </EmptyState>
        <EmptyState
          v-else
          title="No deliveries yet"
          description="Notifications of alert rules and reports appear here once they are sent."
        />
      </template>

      <div class="@container">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead class="pr-0"><span class="sr-only">Payload</span></TableHead>
              <TableHead>Created</TableHead>
              <TableHead>Kind</TableHead>
              <TableHead>Status</TableHead>
              <TableHead class="text-right">Failed tries</TableHead>
              <TableHead>Last error</TableHead>
              <TableHead v-if="!channelId">Channel</TableHead>
              <TableHead>Source</TableHead>
              <TableHead><span class="sr-only">Actions</span></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <template v-for="delivery in deliveries" :key="delivery.id">
              <TableRow :data-testid="`delivery-${delivery.id}`">
                <TableCell class="w-0 pr-0">
                  <Button
                    :id="`${id}-toggle-${delivery.id}`"
                    type="button"
                    variant="ghost"
                    size="icon"
                    :aria-expanded="opened.has(delivery.id)"
                    :aria-controls="`${id}-payload-${delivery.id}`"
                    :aria-label="`Payload of the delivery of ${formatDateTime(delivery.created_at)}`"
                    :data-testid="`toggle-${delivery.id}`"
                    @click="toggle(delivery.id)"
                  >
                    <ChevronDown v-if="opened.has(delivery.id)" class="size-4" aria-hidden="true" />
                    <ChevronRight v-else class="size-4" aria-hidden="true" />
                  </Button>
                </TableCell>
                <TableCell>{{ formatDateTime(delivery.created_at) }}</TableCell>
                <TableCell>{{ KIND_LABELS[delivery.kind] }}</TableCell>
                <TableCell>
                  <Badge :variant="delivery.status === 'failed' ? 'destructive' : 'outline'">
                    {{ STATUS_LABELS[delivery.status] }}
                  </Badge>
                </TableCell>
                <TableCell class="text-right">{{ delivery.attempt_count }}</TableCell>
                <TableCell class="max-w-sm min-w-40 break-words whitespace-normal text-muted-foreground">
                  {{ delivery.last_error }}
                </TableCell>
                <TableCell v-if="!channelId" class="max-w-xs min-w-32 break-words whitespace-normal">
                  <template v-if="isDeleted(delivery.channel_id)">Deleted channel</template>
                  <RouterLink
                    v-else
                    :to="`/settings/channels/${delivery.channel_id}`"
                    class="underline underline-offset-4 hover:text-foreground"
                  >
                    {{ channelNames.get(delivery.channel_id) ?? 'View channel' }}
                  </RouterLink>
                </TableCell>
                <TableCell>
                  <RouterLink
                    v-if="delivery.report_id"
                    :to="`/reports/${delivery.report_id}`"
                    class="underline underline-offset-4 hover:text-foreground"
                  >
                    Report
                  </RouterLink>
                  <RouterLink
                    v-else-if="delivery.rule_id"
                    :to="`/alert-rules/${delivery.rule_id}`"
                    class="underline underline-offset-4 hover:text-foreground"
                  >
                    Alert rule
                  </RouterLink>
                </TableCell>
                <TableCell>
                  <Button
                    v-if="canSendAgain(delivery) || sending.has(delivery.id)"
                    type="button"
                    variant="outline"
                    size="sm"
                    :aria-label="`Send again the delivery of ${formatDateTime(delivery.created_at)}`"
                    :data-testid="`replay-${delivery.id}`"
                    :disabled="sending.has(delivery.id)"
                    @click="sendAgain(delivery)"
                  >
                    Send again
                  </Button>
                </TableCell>
              </TableRow>
              <TableRow v-if="sendErrors.has(delivery.id)" class="hover:bg-transparent">
                <TableCell :colspan="columnCount" class="whitespace-normal">
                  <p
                    class="sticky left-2 w-[calc(100cqw-1rem)] text-sm text-destructive"
                    role="alert"
                    :data-testid="`replay-error-${delivery.id}`"
                  >
                    {{ sendErrors.get(delivery.id) }}
                  </p>
                </TableCell>
              </TableRow>
              <TableRow
                v-if="opened.has(delivery.id)"
                :id="`${id}-payload-${delivery.id}`"
                class="hover:bg-transparent"
              >
                <TableCell :colspan="columnCount" class="whitespace-normal">
                  <!-- As wide as what is visible of the table, which can scroll sideways. -->
                  <div class="sticky left-2 w-[calc(100cqw-1rem)]">
                    <DeliveryPayload :delivery-id="delivery.id" />
                  </div>
                </TableCell>
              </TableRow>
            </template>
          </TableBody>
        </Table>
      </div>
    </PageState>

    <PagerButtons
      v-if="!isRefused"
      :has-prev="hasPrev"
      :has-next="hasNext"
      :disabled="status === 'loading'"
      @prev="prevPage"
      @next="nextPage"
    />
  </div>
</template>
