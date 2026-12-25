<!-- ABOUTME: The names of the watchlists that narrow an alert rule or a report, each a link to its page. -->
<!-- ABOUTME: One that is not among the organization's watchlists any more is named as deleted. -->

<script setup lang="ts">
import { computed, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PageState from '@/components/PageState.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import { deletedWatchlistName, loadWatchlists, sameWatchlists } from '@/lib/watchlists'

const props = defineProps<{ ids: string[] }>()

defineSlots<{
  /** What it means that every one of the watchlists was deleted. */
  allDeleted: () => unknown
}>()

const { data, status, message, reload } = useOrgResource(
  (orgId, signal) => loadWatchlists(orgId, signal, props.ids),
  {
    fallback: 'Failed to load the names of the watchlists. Please try again.',
    // The record belongs to the org that was active, and the page leaves with it.
    onOrgChange: () => {},
  },
)

// Each refresh of the record brings another array, mostly with the same IDs.
watch(
  () => props.ids,
  (ids, before) => {
    if (!sameWatchlists(ids, before)) void reload()
  },
)

const rows = computed(() => {
  const names = new Map(data.value?.map(({ id, name }) => [id, name]))
  return props.ids.map((id) => ({ id, name: names.get(id) }))
})
const allDeleted = computed(() => rows.value.every(({ name }) => name === undefined))
</script>

<template>
  <PageState :status="status" :message="message" loading-text="Loading watchlists..." @retry="reload">
    <ul class="list-disc space-y-1 pl-5 text-sm">
      <li v-for="{ id, name } in rows" :key="id" class="break-words">
        <RouterLink v-if="name !== undefined" :to="`/watchlists/${id}`" class="underline underline-offset-4">
          {{ name }}
        </RouterLink>
        <template v-else>{{ deletedWatchlistName(id) }}</template>
      </li>
    </ul>
    <p v-if="allDeleted" class="mt-2 text-sm font-medium"><slot name="allDeleted" /></p>
  </PageState>
</template>
