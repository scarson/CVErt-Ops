<!-- ABOUTME: Runs a saved search and shows the CVEs that match it now, last changed first, page by page. -->
<!-- ABOUTME: Mounted once the search is loaded, so that nothing is run for one the caller cannot see. -->

<script setup lang="ts">
import { computed, nextTick, ref, useTemplateRef, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PagerButtons from '@/components/PagerButtons.vue'
import PageState from '@/components/PageState.vue'
import CveResultsTable from '@/components/cve/CveResultsTable.vue'
import { useOrgResource, type ResourceStatus } from '@/composables/useOrgResource'
import { usePagination } from '@/composables/usePagination'
import client from '@/lib/api/client'
import { storedQueryFaults } from '@/lib/alertRules/messages'

const props = defineProps<{ searchId: string; canEdit: boolean }>()

const emit = defineEmits<{
  /** The caller may not see the search any more, or not now, so the page must not show it either. */
  refused: [status: ResourceStatus, message: string]
  /** The results come from a later run than the first, and the search may have been changed since. */
  ranAgain: []
}>()

const { cursor, hasPrev, hasNext, setNextCursor, goNext, goPrev } = usePagination()

// The stored query is one the server does not accept. Running it again would not help.
const invalidQuery = ref(false)
const queryFaults = ref('')

const { data, status, message, reload } = useOrgResource(
  async (orgId, signal) => {
    const result = await client.POST('/orgs/{org_id}/saved-searches/{id}/execute', {
      params: {
        path: { org_id: orgId, id: props.searchId },
        query: { cursor: cursor.value ?? undefined, limit: 25 },
      },
      signal,
    })
    if (result.response.status === 422) {
      queryFaults.value = storedQueryFaults(result.error, 'query_json')
      invalidQuery.value = true
    }
    return result
  },
  {
    fallback: 'Failed to run the search. Please try again.',
    // The search belongs to the org that was active, and the page leaves with it.
    onOrgChange: () => {},
  },
)

watch(data, (page) => setNextCursor(page?.next_cursor))

watch(status, (now) => {
  if (now === 'notFound' || now === 'forbidden' || now === 'suspended') emit('refused', now, message.value)
})

// The pager goes away with the results, and keyboard focus with it.
const notice = useTemplateRef('notice')
watch(invalidQuery, async () => {
  await nextTick()
  if (document.activeElement === document.body) notice.value?.focus()
})

const isEmpty = computed(() => data.value?.items.length === 0)
// The server applies a regular expression to a page after reading it, so a page can be empty
// while a later one is not.
const emptyText = computed(() => {
  if (hasNext.value) return 'No CVE on this page matches. There are more pages to look through.'
  return hasPrev.value ? 'No more CVEs match.' : 'No CVE matches this search.'
})

async function runAgain() {
  await reload()
  if (status.value === 'ready') emit('ranAgain')
}

function turn(page: () => void) {
  page()
  void runAgain()
}
</script>

<template>
  <p v-if="invalidQuery" ref="notice" tabindex="-1" class="text-sm wrap-anywhere" role="alert" data-testid="invalid-query">
    This search cannot be run, because its query is not valid.{{ queryFaults && ` ${queryFaults}.` }}
    <RouterLink v-if="canEdit" :to="`/saved-searches/${searchId}/edit`" class="underline underline-offset-4">
      Edit the search
    </RouterLink>
    <template v-else>The person who made it, or an admin, can correct it.</template>
  </p>
  <div v-else class="space-y-4">
    <PageState
      :status="status"
      :message="message"
      :empty="isEmpty"
      loading-text="Running the search..."
      @retry="runAgain"
    >
      <template #empty>
        <p class="text-sm text-muted-foreground" data-testid="no-results">{{ emptyText }}</p>
      </template>
      <CveResultsTable :items="data?.items ?? []" :loading="false" />
    </PageState>

    <PagerButtons
      v-if="hasPrev || hasNext || !isEmpty"
      :has-prev="hasPrev"
      :has-next="hasNext"
      :disabled="status === 'loading'"
      @prev="turn(goPrev)"
      @next="turn(goNext)"
    />
  </div>
</template>
