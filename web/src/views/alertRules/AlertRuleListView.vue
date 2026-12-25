<!-- ABOUTME: Alert rule list page: each rule with its status and conditions, newest first. -->
<!-- ABOUTME: The status filter is part of the URL; pages follow the API's cursor. -->

<script setup lang="ts">
import { computed, useId, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Plus } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import PagerButtons from '@/components/PagerButtons.vue'
import PageState from '@/components/PageState.vue'
import RuleStatusBadge from '@/components/alertRules/RuleStatusBadge.vue'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import { usePagination } from '@/composables/usePagination'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import { describeConditions } from '@/lib/alertRules/describe'
import { RULE_STATUSES, STATUS_LABELS } from '@/lib/alertRules/status'
import { formatRelativeTime } from '@/lib/dates'

// The `status` of the URL's query, as it is. A value that is no status is ignored.
const props = defineProps<{ status?: unknown }>()

const router = useRouter()
const { atLeast } = useOrgRole()
const canCreate = computed(() => atLeast('member'))

const filterId = useId()
const filter = computed(() => RULE_STATUSES.find((status) => status === props.status))

const { cursor, hasPrev, hasNext, setNextCursor, goNext, goPrev, reset } = usePagination()

const {
  data,
  status: loadStatus,
  message,
  reload,
} = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/alert-rules', {
      params: {
        path: { org_id: orgId },
        query: { status: filter.value, limit: 20, cursor: cursor.value ?? undefined },
      },
      signal,
    }),
  { fallback: 'Failed to load alert rules. Please try again.', onOrgChange: loadFirstPage },
)

watch(data, (page) => setNextCursor(page?.next_cursor))
watch(filter, loadFirstPage)

function loadFirstPage() {
  reset()
  void reload()
}

function turn(page: () => void) {
  page()
  void reload()
}

function setFilter(status: string | undefined) {
  void router.push({ query: status ? { status } : {} })
}

// The button that clears the filter goes away with the empty state.
function clearFilter() {
  document.getElementById(filterId)?.focus()
  setFilter(undefined)
}

function summary(rule: components['schemas']['AlertRuleEntry']): string {
  return describeConditions(rule.conditions).join(` ${rule.logic} `)
}
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Alert Rules</h1>
        <p class="text-sm text-muted-foreground">
          Get notified when a CVE starts to match the conditions you set
        </p>
      </div>
      <Button v-if="canCreate && loadStatus !== 'suspended'" as-child>
        <RouterLink to="/alert-rules/new">
          <Plus class="mr-2 size-4" aria-hidden="true" />
          New rule
        </RouterLink>
      </Button>
    </div>

    <div class="flex items-center gap-2 text-sm">
      <label :for="filterId">Status</label>
      <NativeSelect
        :id="filterId"
        :model-value="filter ?? ''"
        class="w-40"
        data-testid="status-filter"
        @update:model-value="setFilter"
      >
        <option value="">All</option>
        <option v-for="status in RULE_STATUSES" :key="status" :value="status">
          {{ STATUS_LABELS[status] }}
        </option>
      </NativeSelect>
    </div>

    <PageState
      :status="loadStatus"
      :message="message"
      :empty="data?.items.length === 0"
      loading-text="Loading alert rules..."
      @retry="reload"
    >
      <template #empty>
        <EmptyState
          v-if="hasPrev"
          title="No more rules"
          description="Go back to the previous page to see the others."
        />
        <EmptyState
          v-else-if="filter"
          :title="`No rules with the status ${STATUS_LABELS[filter]}`"
          description="Rules with another status are not shown."
        >
          <template #action>
            <Button type="button" variant="outline" data-testid="clear-filter" @click="clearFilter">
              Show all rules
            </Button>
          </template>
        </EmptyState>
        <EmptyState
          v-else
          title="No alert rules yet"
          :description="
            canCreate
              ? 'A rule sends a notification when a CVE starts to match its conditions.'
              : 'A rule sends a notification when a CVE starts to match its conditions. A member of this organization can create one.'
          "
        >
          <template v-if="canCreate" #action>
            <Button as-child variant="outline">
              <RouterLink to="/alert-rules/new">Create a rule</RouterLink>
            </Button>
          </template>
        </EmptyState>
      </template>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead class="w-28">Status</TableHead>
            <TableHead>Conditions</TableHead>
            <TableHead class="w-24 text-right">Watchlists</TableHead>
            <TableHead class="w-40">Last updated</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="rule in data?.items" :key="rule.id">
            <TableCell class="max-w-80 min-w-56 font-medium break-words whitespace-normal">
              <RouterLink
                :to="`/alert-rules/${rule.id}`"
                class="underline underline-offset-4 hover:text-foreground"
              >
                {{ rule.name }}
              </RouterLink>
            </TableCell>
            <TableCell><RuleStatusBadge :status="rule.status" /></TableCell>
            <TableCell class="w-full max-w-0 min-w-64 truncate text-muted-foreground">
              {{ summary(rule) }}
            </TableCell>
            <TableCell class="text-right">{{ rule.watchlist_ids.length }}</TableCell>
            <TableCell class="whitespace-nowrap text-muted-foreground">
              {{ formatRelativeTime(rule.updated_at) }}
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </PageState>

    <PagerButtons
      v-if="hasPrev || data?.items.length !== 0"
      :has-prev="hasPrev"
      :has-next="hasNext"
      :disabled="loadStatus === 'loading'"
      @prev="turn(goPrev)"
      @next="turn(goNext)"
    />
  </div>
</template>
