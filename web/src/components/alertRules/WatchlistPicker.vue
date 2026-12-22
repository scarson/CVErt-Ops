<!-- ABOUTME: Checkboxes for the watchlists that narrow an alert rule. -->
<!-- ABOUTME: Only the user changes the selection: a failed load or a deleted watchlist leaves it as it is. -->

<script setup lang="ts">
import { computed, useId } from 'vue'
import PageState from '@/components/PageState.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import { deletedWatchlistName, loadWatchlists } from '@/lib/watchlists'

defineProps<{ error?: string }>()

const selected = defineModel<string[]>({ required: true })

const hintId = useId()
const errorId = useId()

const { data, status, message, reload } = useOrgResource(loadWatchlists, {
  fallback: 'Failed to load the watchlists. Your selection stays as it is.',
  // The selection belongs to the org that was active, and the page leaves with it.
  onOrgChange: () => {},
})

const initial = [...selected.value]

// A deleted watchlist keeps its row when it is unchecked, so that keyboard focus stays there.
const rows = computed(() => {
  const listed = (data.value ?? []).map(({ id, name }) => ({ id, name }))
  const known = new Set(listed.map(({ id }) => id))
  const deleted = initial.filter((id) => !known.has(id))
  return [...listed, ...deleted.map((id) => ({ id, name: deletedWatchlistName(id) }))]
})

const deletedSelected = computed(() => {
  const listed = new Set(data.value?.map(({ id }) => id))
  return selected.value.some((id) => !listed.has(id))
})

function toggle(id: string, event: Event) {
  const others = selected.value.filter((other) => other !== id)
  selected.value = (event.target as HTMLInputElement).checked ? [...others, id] : others
}
</script>

<template>
  <fieldset :aria-describedby="`${hintId} ${errorId}`" class="min-w-0 space-y-2">
    <legend class="text-lg font-semibold">Watchlists</legend>
    <p :id="hintId" class="text-sm text-muted-foreground">
      With watchlists selected, only CVEs that affect an item of one of them match. This applies in addition to
      the conditions, even when any one condition is enough. With none selected, the conditions alone decide.
    </p>
    <PageState :status="status" :message="message" loading-text="Loading watchlists..." @retry="reload">
      <p v-if="rows.length === 0" class="text-sm">This organization has no watchlists.</p>
      <div v-else class="max-h-64 space-y-2 overflow-y-auto rounded-md border p-3">
        <label v-for="row in rows" :key="row.id" class="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            class="size-4 shrink-0 accent-primary"
            :data-testid="`watchlist-${row.id}`"
            :checked="selected.includes(row.id)"
            @change="toggle(row.id, $event)"
          />
          <span class="min-w-0 break-words">{{ row.name }}</span>
        </label>
      </div>
      <p v-if="deletedSelected" class="text-sm">
        Clear the deleted watchlists: they match no CVE, and a preview or another selection is refused with them.
      </p>
    </PageState>
    <p :id="errorId" class="text-sm text-destructive" :role="error ? 'alert' : undefined">{{ error }}</p>
  </fieldset>
</template>
