<!-- ABOUTME: The CVEs an alert rule has matched, newest first, open and resolved. -->
<!-- ABOUTME: Loads again when an activation scan ends, because the scan records matches. -->

<script setup lang="ts">
import { computed, ref, shallowRef, useId, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PagerButtons from '@/components/PagerButtons.vue'
import PageState from '@/components/PageState.vue'
import { Badge } from '@/components/ui/badge'
import { NativeSelect } from '@/components/ui/native-select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { usePagination } from '@/composables/usePagination'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import type { RuleStatus } from '@/lib/alertRules/status'
import { formatDateTime } from '@/lib/dates'
import { itemLabel, sameWatchlists } from '@/lib/watchlists'

type AlertEvent = components['schemas']['AlertEventEntry']

const props = defineProps<{ ruleId: string; ruleStatus: RuleStatus; watchlistIds: string[] }>()

const hasWatchlists = computed(() => props.watchlistIds.length > 0)

const filterId = useId()
const matching = ref<'' | 'true' | 'false'>('')
const { cursor, hasPrev, hasNext, setNextCursor, goNext, goPrev, reset } = usePagination()

const { data, status, message, stale, reload, refresh } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/alert-events', {
      params: {
        path: { org_id: orgId },
        query: {
          rule_id: props.ruleId,
          limit: 25,
          last_match_state: matching.value || undefined,
          cursor: cursor.value ?? undefined,
          expand: hasWatchlists.value ? 'rule' : undefined,
        },
      },
      signal,
    }),
  {
    fallback: 'Failed to load the matches. Please try again.',
    // The rule belongs to the org that was active, and the page leaves with it.
    onOrgChange: () => {},
  },
)

watch(data, (page) => setNextCursor(page?.next_cursor))
watch(matching, () => {
  reset()
  void reload()
})
// The page that was loaded for other watchlists than the rule has now. Its matches stay on screen
// until the next page is there, which keeps keyboard focus, and its items do not.
const otherListsPage = shallowRef<typeof data.value>(null)
const itemsLoaded = computed(() => data.value !== otherListsPage.value)

watch([() => props.ruleStatus, () => props.watchlistIds], ([, lists], [before, listsBefore]) => {
  const otherLists = !sameWatchlists(lists, listsBefore)
  if (otherLists) otherListsPage.value = data.value
  if (otherLists || (before === 'activating' && props.ruleStatus !== before)) void refresh()
})

// A list can hold many versions of one package.
const SHOWN_ITEMS = 3

/** The first watchlist items that match the event's CVE, confirmed ones first, and how many more there are. */
function matchedItems(event: AlertEvent) {
  const items = (event.rule?.matched_watchlist_items ?? []).map((item) => ({
    id: item.item_id,
    label: itemLabel(item),
    unconfirmed: item.verdict === 'cannot_evaluate',
    reason: item.reason,
  }))
  const sorted = [...items.filter((i) => !i.unconfirmed), ...items.filter((i) => i.unconfirmed)]
  return { shown: sorted.slice(0, SHOWN_ITEMS), more: Math.max(0, sorted.length - SHOWN_ITEMS) }
}

const rows = computed(() => data.value?.items.map((event) => ({ event, items: matchedItems(event) })) ?? [])
const anyUnconfirmed = computed(() => itemsLoaded.value && rows.value.some((row) => row.items.shown.some((i) => i.unconfirmed)))

const NO_MATCHES = { '': 'No matches yet.', true: 'No open matches.', false: 'No resolved matches.' }

function turn(page: () => void) {
  page()
  void reload()
}
</script>

<template>
  <div class="space-y-4">
    <div class="flex items-center gap-2 text-sm">
      <label :for="filterId">Show</label>
      <NativeSelect :id="filterId" v-model="matching" class="w-32" data-testid="matches-filter">
        <option value="">All</option>
        <option value="true">Open</option>
        <option value="false">Resolved</option>
      </NativeSelect>
    </div>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      :empty="data?.items.length === 0"
      loading-text="Loading matches..."
      @retry="reload"
    >
      <template #empty>
        <p class="text-sm text-muted-foreground">{{ hasPrev ? 'No more matches.' : NO_MATCHES[matching] }}</p>
      </template>
      <p class="mb-3 text-sm text-muted-foreground">
        A CVE that changes and still matches gets another row. &ldquo;Not sent&rdquo; marks a match without a
        notification: found by a scan of the existing CVEs, or while the organization was suspended.
        <template v-if="anyUnconfirmed">
          For a package marked &ldquo;Not confirmed&rdquo; or &ldquo;Version not assessed&rdquo;, it is not known whether this version is affected.
          &ldquo;Version not assessed&rdquo; means the advisory warns about other versions and its ranges omit this release line.
        </template>
      </p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>CVE</TableHead>
            <TableHead>State</TableHead>
            <TableHead v-if="hasWatchlists">Matching items now</TableHead>
            <TableHead>First fired</TableHead>
            <TableHead>Last fired</TableHead>
            <TableHead class="text-right">Times fired</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="{ event, items } in rows" :key="event.id">
            <TableCell class="font-medium whitespace-nowrap">
              <RouterLink
                :to="`/cves/${event.cve_id}`"
                class="underline underline-offset-4 hover:text-foreground"
              >
                {{ event.cve_id }}
              </RouterLink>
            </TableCell>
            <TableCell>
              <span class="flex items-center gap-2">
                {{ event.last_match_state ? 'Open' : 'Resolved' }}
                <Badge v-if="event.suppress_delivery" variant="outline">Not sent</Badge>
              </span>
            </TableCell>
            <TableCell v-if="hasWatchlists" class="min-w-56 whitespace-normal" data-testid="matched-items">
              <span v-if="!itemsLoaded" class="text-muted-foreground">{{ stale ? 'Not loaded' : 'Loading...' }}</span>
              <ul v-else-if="items.shown.length > 0" class="space-y-1">
                <li v-for="item in items.shown" :key="item.id" class="wrap-anywhere">
                  <span class="font-mono text-sm">{{ item.label }}</span> <Badge v-if="item.unconfirmed" variant="outline">
                    {{ item.reason === 'version_not_assessed' ? 'Version not assessed' : 'Not confirmed' }}
                  </Badge>
                </li>
                <li v-if="items.more > 0" class="text-muted-foreground">and {{ items.more }} more</li>
              </ul>
              <span v-else class="text-muted-foreground">None</span>
            </TableCell>
            <TableCell class="whitespace-nowrap text-muted-foreground">
              {{ formatDateTime(event.first_fired_at) }}
            </TableCell>
            <TableCell class="whitespace-nowrap text-muted-foreground">
              {{ formatDateTime(event.last_fired_at) }}
            </TableCell>
            <TableCell class="text-right">{{ event.times_fired }}</TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </PageState>

    <PagerButtons
      v-if="hasPrev || data?.items.length !== 0"
      :has-prev="hasPrev"
      :has-next="hasNext"
      :disabled="status === 'loading'"
      @prev="turn(goPrev)"
      @next="turn(goNext)"
    />
  </div>
</template>
