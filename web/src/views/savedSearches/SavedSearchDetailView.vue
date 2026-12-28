<!-- ABOUTME: Saved search page: the search in words, and the CVEs that match it now. -->
<!-- ABOUTME: Edit and Delete are there for those whom the server lets change the search. -->

<script setup lang="ts">
import { computed, nextTick, ref, useTemplateRef, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ArrowLeft, Pencil, Trash2 } from 'lucide-vue-next'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import PageState from '@/components/PageState.vue'
import SavedSearchResults from '@/components/savedSearches/SavedSearchResults.vue'
import { Button } from '@/components/ui/button'
import { useOrgResource, type ResourceStatus } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { formatDateTime } from '@/lib/dates'
import { NOT_FOUND, canModify, changeRefusal, queryInWords } from '@/lib/savedSearches'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{ id: string }>()

const LIST = '/saved-searches'

const auth = useAuthStore()
const router = useRouter()
const { role } = useOrgRole()

const {
  data: search,
  status,
  message,
  reload,
  refresh,
} = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/saved-searches/{id}', {
      params: { path: { org_id: orgId, id: props.id } },
      signal,
    }),
  {
    fallback: 'Failed to load the saved search. Please try again.',
    onOrgChange: () => {
      void router.push(LIST)
    },
  },
)

const deleting = ref(false)

function onRefused(reason: ResourceStatus, text: string) {
  search.value = null
  status.value = reason
  message.value = text
}

// When the search leaves the page, the control in use goes with it.
const heading = useTemplateRef('heading')
watch(search, async (now) => {
  if (now) return
  await nextTick()
  if (status.value !== 'loading' && document.activeElement === document.body) heading.value?.focus()
})

watch(
  () => props.id,
  () => {
    deleting.value = false
    void reload()
  },
)

const canEdit = computed(() => search.value !== null && canModify(search.value, role.value))
const query = computed(() => queryInWords(search.value?.query_json))

const visibility = computed(() => {
  if (!search.value?.is_shared) return 'Private. Only you can see it.'
  return search.value.is_creator
    ? 'Shared by you with everyone in the organization.'
    : 'Shared with everyone in the organization.'
})

async function deleteSearch(): Promise<string | null> {
  const fallback = 'Could not delete the search. Please try again.'
  try {
    const { error, response } = await client.DELETE('/orgs/{org_id}/saved-searches/{id}', {
      params: { path: { org_id: auth.activeOrgId!, id: props.id } },
    })
    // A search that is gone already is what was asked for.
    if (response.ok || response.status === 404) return null
    // The search may be private again, and is then not for the caller to see.
    if (response.status === 403) void refresh()
    return changeRefusal(error, response.status, fallback)
  } catch {
    return fallback
  }
}

function onDeleted() {
  void router.push(LIST)
}
</script>

<template>
  <div class="space-y-6">
    <RouterLink
      :to="LIST"
      class="inline-flex items-center text-sm text-muted-foreground hover:text-foreground"
    >
      <ArrowLeft class="mr-1 size-4" aria-hidden="true" />
      Back to saved searches
    </RouterLink>

    <div class="flex flex-wrap items-start justify-between gap-4">
      <h1 ref="heading" tabindex="-1" class="min-w-0 text-2xl font-semibold tracking-tight wrap-anywhere">{{ search?.name ?? 'Saved Search' }}</h1>
      <div v-if="search && canEdit" class="flex flex-wrap items-center gap-2">
        <Button as-child variant="outline">
          <RouterLink :to="`${LIST}/${search.id}/edit`" data-testid="edit-search">
            <Pencil class="mr-1 size-4" aria-hidden="true" />
            Edit
          </RouterLink>
        </Button>
        <Button type="button" variant="outline" data-testid="delete-search" @click="deleting = true">
          <Trash2 class="mr-1 size-4 text-destructive" aria-hidden="true" />
          Delete
        </Button>
      </div>
    </div>

    <PageState
      :status="status"
      :message="status === 'notFound' ? NOT_FOUND : message"
      :back="{ label: 'Back to saved searches', to: LIST }"
      loading-text="Loading the saved search..."
      @retry="reload"
    >
      <div v-if="search" class="space-y-8">
        <div class="space-y-1 text-sm text-muted-foreground">
          <p>{{ visibility }}</p>
          <p>Last updated {{ formatDateTime(search.updated_at) }}</p>
        </div>

        <section aria-labelledby="search-query-heading" class="space-y-3" data-testid="search-query">
          <h2 id="search-query-heading" class="text-lg font-semibold">Conditions</h2>
          <p class="text-sm">
            Finds the CVEs for which
            <template v-if="query.conditions.length === 1">this is true:</template>
            <template v-else-if="query.logic === 'or'">any of these is true:</template>
            <template v-else>all of these are true:</template>
          </p>
          <ul class="list-disc space-y-1 pl-5 text-sm">
            <li v-for="(condition, index) in query.conditions" :key="index" class="wrap-anywhere">
              {{ condition }}
            </li>
          </ul>
        </section>

        <section aria-labelledby="search-results-heading" class="space-y-3">
          <h2 id="search-results-heading" class="text-lg font-semibold">Results</h2>
          <!-- Loaded again after the results, so that the conditions above are not older than these. -->
          <SavedSearchResults
            :key="search.id"
            :search-id="search.id"
            :can-edit="canEdit"
            @refused="onRefused"
            @ran-again="refresh"
          />
        </section>
      </div>
    </PageState>

    <ConfirmDialog
      v-if="search"
      v-model:open="deleting"
      title="Delete this search?"
      :description="
        [
          !search.is_creator && 'Another member made it.',
          search.is_shared && 'Everyone in the organization loses it.',
          'This cannot be undone.',
        ]
          .filter(Boolean)
          .join(' ')
      "
      confirm-label="Delete"
      pending-label="Deleting..."
      :action="deleteSearch"
      @done="onDeleted"
    />
  </div>
</template>
