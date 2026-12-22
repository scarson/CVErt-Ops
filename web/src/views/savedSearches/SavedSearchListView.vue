<!-- ABOUTME: Saved search list page: the caller's own searches and those shared with the organization. -->
<!-- ABOUTME: The visibility filter is part of the URL. The API gives one page of at most 200. -->

<script setup lang="ts">
import { computed, useId, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Plus } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import PageState from '@/components/PageState.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { formatRelativeTime } from '@/lib/dates'

// The `visibility` of the URL's query, as it is. Any other value than these is ignored.
const props = defineProps<{ visibility?: unknown }>()

const VISIBILITIES = ['private', 'shared'] as const
const MAX_LISTED = 200

const router = useRouter()
const { atLeast } = useOrgRole()
const canCreate = computed(() => atLeast('member'))

const filterId = useId()
const filter = computed(() => VISIBILITIES.find((visibility) => visibility === props.visibility))

const { data, status, message, reload } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/saved-searches', {
      params: { path: { org_id: orgId }, query: { visibility: filter.value } },
      signal,
    }),
  { fallback: 'Failed to load saved searches. Please try again.' },
)

watch(filter, reload)

function setFilter(visibility: string | undefined) {
  void router.push({ query: visibility ? { visibility } : {} })
}

// The button that clears the filter goes away with the empty state.
function clearFilter() {
  document.getElementById(filterId)?.focus()
  setFilter(undefined)
}

const EMPTY = {
  private: {
    title: 'You have no private searches',
    description: 'A private search is one that only you can see. Shared searches are not shown.',
  },
  shared: {
    title: 'No shared searches',
    description: 'A shared search is one that everyone in the organization can see. Your private searches are not shown.',
  },
}
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Saved Searches</h1>
        <p class="text-sm text-muted-foreground">
          Keep a set of conditions and see the CVEs that match them at any time
        </p>
      </div>
      <Button v-if="canCreate" as-child>
        <RouterLink to="/saved-searches/new">
          <Plus class="mr-2 size-4" aria-hidden="true" />
          New search
        </RouterLink>
      </Button>
    </div>

    <div class="flex items-center gap-2 text-sm">
      <label :for="filterId">Visibility</label>
      <NativeSelect
        :id="filterId"
        :model-value="filter ?? ''"
        class="w-40"
        data-testid="visibility-filter"
        @update:model-value="setFilter"
      >
        <option value="">All</option>
        <option value="private">Private</option>
        <option value="shared">Shared</option>
      </NativeSelect>
    </div>

    <PageState
      :status="status"
      :message="message"
      :empty="data?.items.length === 0"
      loading-text="Loading saved searches..."
      @retry="reload"
    >
      <template #empty>
        <EmptyState v-if="filter" :title="EMPTY[filter].title" :description="EMPTY[filter].description">
          <template #action>
            <Button type="button" variant="outline" data-testid="clear-filter" @click="clearFilter">
              Show all searches
            </Button>
          </template>
        </EmptyState>
        <EmptyState
          v-else
          title="No saved searches yet"
          :description="
            canCreate
              ? 'A saved search keeps a set of conditions, for you or for everyone in the organization.'
              : 'A saved search keeps a set of conditions. A member of this organization can create one and share it.'
          "
        >
          <template v-if="canCreate" #action>
            <Button as-child variant="outline">
              <RouterLink to="/saved-searches/new">Create a search</RouterLink>
            </Button>
          </template>
        </EmptyState>
      </template>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead class="w-48">Visibility</TableHead>
            <TableHead class="w-40">Last updated</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="search in data?.items" :key="search.id">
            <TableCell class="min-w-48 font-medium wrap-anywhere whitespace-normal">
              <RouterLink
                :to="`/saved-searches/${search.id}`"
                class="underline underline-offset-4 hover:text-foreground"
              >
                {{ search.name }}
              </RouterLink>
              <span v-if="search.is_creator" class="ml-2 text-xs font-normal text-muted-foreground">Yours</span>
            </TableCell>
            <TableCell>
              <Badge :variant="search.is_shared ? 'secondary' : 'outline'">
                {{ search.is_shared ? 'Shared' : 'Private' }}
              </Badge>
            </TableCell>
            <TableCell class="whitespace-nowrap text-muted-foreground">
              {{ formatRelativeTime(search.updated_at) }}
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>
      <p v-if="data?.items.length === MAX_LISTED" class="mt-4 text-sm text-muted-foreground">
        Only the {{ MAX_LISTED }} most recently updated searches are shown. Older ones may be missing.
      </p>
    </PageState>
  </div>
</template>
