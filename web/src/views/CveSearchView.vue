<!-- ABOUTME: CVE search page -- main search interface with filters and results. -->
<!-- ABOUTME: Primary landing page for authenticated users. -->

<script setup lang="ts">
import { ref, onMounted, watch } from 'vue'
import { useRoute, useRouter, type LocationQuery } from 'vue-router'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import CveSearchFilters from '@/components/cve/CveSearchFilters.vue'
import CveResultsTable from '@/components/cve/CveResultsTable.vue'
import { Button } from '@/components/ui/button'
import { usePagination } from '@/composables/usePagination'
import { ChevronLeft, ChevronRight } from 'lucide-vue-next'

type CVEItem = components['schemas']['CVEItem']

interface SearchFilters {
  query: string
  severity: string
  kevOnly: boolean
  ransomwareOnly: boolean
}

const route = useRoute()
const router = useRouter()

function filtersFromQuery(urlQuery: LocationQuery): SearchFilters {
  return {
    query: (urlQuery.q as string) ?? '',
    severity: (urlQuery.severity as string) ?? '',
    kevOnly: urlQuery.in_cisa_kev === 'true',
    ransomwareOnly: urlQuery.kev_ransomware_use === 'true',
  }
}

const initialFilters = filtersFromQuery(route.query)
const query = ref(initialFilters.query)
const severity = ref(initialFilters.severity)
const kevOnly = ref(initialFilters.kevOnly)
const ransomwareOnly = ref(initialFilters.ransomwareOnly)
// Changing the filter form's key remounts it, which discards edits the user did not submit.
const filterFormKey = ref(0)
const items = ref<CVEItem[]>([])
const loading = ref(false)
const error = ref('')

const { cursor, hasPrev, hasNext, setNextCursor, goNext, goPrev, reset } = usePagination()

const PAGE_LIMIT = 25
let fetchId = 0

async function fetchCves() {
  const currentFetchId = ++fetchId
  loading.value = true
  error.value = ''

  const params: Record<string, unknown> = {
    limit: PAGE_LIMIT,
  }
  if (query.value) params.q = query.value
  if (severity.value) params.severity = [severity.value]
  if (kevOnly.value) params.in_cisa_kev = 'true'
  if (ransomwareOnly.value) params.kev_ransomware_use = 'true'
  if (cursor.value) params.cursor = cursor.value

  // A thrown request shows the error, not endless loading.
  try {
    const { data, error: apiError } = await client.GET('/cves', {
      params: {
        query: params as Record<string, never>,
      },
    })

    // Discard stale response if a newer fetch was started.
    if (currentFetchId !== fetchId) return

    if (apiError || !data) {
      showSearchFailure()
      return
    }

    items.value = data.items
    setNextCursor(data.next_cursor)
  } catch {
    if (currentFetchId !== fetchId) return
    showSearchFailure()
  } finally {
    if (currentFetchId === fetchId) loading.value = false
  }
}

function showSearchFailure() {
  error.value = 'Failed to load CVEs. Please try again.'
  items.value = []
  setNextCursor(undefined)
}

function applyFilters(filters: SearchFilters) {
  query.value = filters.query
  severity.value = filters.severity
  kevOnly.value = filters.kevOnly
  ransomwareOnly.value = filters.ransomwareOnly
}

function isApplied(filters: SearchFilters): boolean {
  return (
    filters.query === query.value &&
    filters.severity === severity.value &&
    filters.kevOnly === kevOnly.value &&
    filters.ransomwareOnly === ransomwareOnly.value
  )
}

function onSearch(filters: SearchFilters) {
  applyFilters(filters)
  reset()
  updateUrl()
  fetchCves()
}

function onNextPage() {
  goNext()
  fetchCves()
}

function onPrevPage() {
  goPrev()
  fetchCves()
}

// Compares route queries independently of key order.
function queryKey(urlQuery: LocationQuery): string {
  return JSON.stringify(Object.entries(urlQuery).sort(([a], [b]) => a.localeCompare(b)))
}

// The query of the URL updateUrl() is writing, until the route changes. A query the route
// already has is not recorded: writing it does not change the route.
let ownUrlWriteKey: string | null = null

function updateUrl() {
  const urlQuery: Record<string, string> = {}
  if (query.value) urlQuery.q = query.value
  if (severity.value) urlQuery.severity = severity.value
  if (kevOnly.value) urlQuery.in_cisa_kev = 'true'
  if (ransomwareOnly.value) urlQuery.kev_ransomware_use = 'true'
  const key = queryKey(urlQuery)
  ownUrlWriteKey = key === queryKey(route.query) ? null : key
  router.replace({ query: urlQuery })
}

// Vue Router reuses this view when only the query changes (a sidebar link, back and forward),
// so the filters and the filter form follow the URL. A query change the view did not write
// discards unsubmitted edits in the form, and fetches only if it changes the filters in use.
watch(
  () => route.query,
  (urlQuery) => {
    const isOwnWrite = queryKey(urlQuery) === ownUrlWriteKey
    ownUrlWriteKey = null
    if (isOwnWrite) return
    filterFormKey.value++
    const filters = filtersFromQuery(urlQuery)
    if (isApplied(filters)) return
    applyFilters(filters)
    reset()
    fetchCves()
  },
)

// Rewrites the URL from the filters in use, which drops URL values the view ignores.
onMounted(() => {
  updateUrl()
  fetchCves()
})
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-semibold tracking-tight">CVE Search</h1>
      <p class="text-sm text-muted-foreground">
        Search and browse the global CVE database.
      </p>
    </div>

    <CveSearchFilters
      :key="filterFormKey"
      :query="query"
      :severity="severity"
      :kev-only="kevOnly"
      :ransomware-only="ransomwareOnly"
      @search="onSearch"
    />

    <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>

    <!-- After a failed search the table would say that no CVE matched -->
    <CveResultsTable v-if="!error" :items="items" :loading="loading" />

    <div class="flex items-center justify-end gap-2">
      <Button
        data-testid="prev-page"
        variant="outline"
        size="sm"
        :disabled="!hasPrev"
        @click="onPrevPage"
      >
        <ChevronLeft class="mr-1 size-4" aria-hidden="true" />
        Previous
      </Button>
      <Button
        data-testid="next-page"
        variant="outline"
        size="sm"
        :disabled="!hasNext"
        @click="onNextPage"
      >
        Next
        <ChevronRight class="ml-1 size-4" aria-hidden="true" />
      </Button>
    </div>
  </div>
</template>
