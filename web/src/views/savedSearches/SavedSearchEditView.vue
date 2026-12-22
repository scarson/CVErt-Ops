<!-- ABOUTME: Page for a new saved search, and for editing one. -->
<!-- ABOUTME: Loads the search to edit, and refuses those whom the server would; the form does the rest. -->

<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRouter } from 'vue-router'
import PageState from '@/components/PageState.vue'
import SavedSearchForm from '@/components/savedSearches/SavedSearchForm.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { NOT_FOUND, canModify } from '@/lib/savedSearches'

/** The search to edit. Without one, the page is for a new search. */
const props = defineProps<{ id?: string }>()

const LIST = '/saved-searches'
const router = useRouter()
const { role } = useOrgRole()

const {
  data: search,
  status,
  message,
  reload,
} = useOrgResource(
  (orgId, signal) =>
    props.id === undefined
      ? null
      : client.GET('/orgs/{org_id}/saved-searches/{id}', {
          params: { path: { org_id: orgId, id: props.id } },
          signal,
        }),
  {
    fallback: 'Failed to load the saved search. Please try again.',
    minRole: 'member',
    onOrgChange: () => {
      void router.push(LIST)
    },
  },
)

// The router keeps this page between two searches, and between a search and a new one.
watch(() => props.id, reload)

const refused = computed(() => search.value !== null && !canModify(search.value, role.value))

const text = computed(() => {
  if (refused.value) return 'Only the person who made this search, or an admin, can change it.'
  return status.value === 'notFound' ? NOT_FOUND : message.value
})

const toList = { label: 'Back to saved searches', to: LIST }
const back = computed(() =>
  props.id === undefined || status.value === 'notFound'
    ? toList
    : { label: 'Back to the search', to: `${LIST}/${props.id}` },
)
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ id === undefined ? 'New Saved Search' : 'Edit Saved Search' }}
    </h1>

    <PageState
      :status="refused ? 'forbidden' : status"
      :message="text"
      :back="back"
      loading-text="Loading the saved search..."
      @retry="reload"
    >
      <SavedSearchForm :key="search?.id ?? 'new'" :search="search" />
    </PageState>
  </div>
</template>
