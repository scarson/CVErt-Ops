<!-- ABOUTME: Checkboxes for the watchlists that narrow an alert rule or a report. -->
<!-- ABOUTME: Only the user changes the selection: a failed load or a deleted watchlist leaves it as it is. -->

<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import PageState from '@/components/PageState.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import { loadWatchlists, MAX_WATCHLISTS, unlistedWatchlistName } from '@/lib/watchlists'

const props = defineProps<{
  error?: string
  /** For a dialog, where the title is not to stand out among the labels of its fields. */
  compact?: boolean
}>()

defineSlots<{
  /** What the selection does, and what it means when it is empty. */
  hint: () => unknown
  /** What to do about selected watchlists that were deleted. */
  deleted: () => unknown
}>()

const selected = defineModel<string[]>({ required: true })

const hintId = useId()
const errorId = useId()

const { data, status, message, reload, refresh } = useOrgResource(loadWatchlists, {
  fallback: 'Failed to load the watchlists. Your selection stays as it is.',
  // The selection belongs to the org that was active, and the page leaves with it.
  onOrgChange: () => {},
})

const complete = computed(() => data.value?.complete ?? false)

// Every watchlist that was selected so far. A deleted one keeps its row when it is unchecked, so
// that keyboard focus stays there.
const held = ref([...selected.value])

// The selection can also come from outside, with a watchlist made since the list was loaded.
watch(selected, (ids) => {
  const added = ids.filter((id) => !held.value.includes(id))
  if (added.length === 0) return
  held.value = [...held.value, ...added]
  if (added.some((id) => !data.value?.watchlists.some((listed) => listed.id === id))) void refresh()
})

// A selection is refused when one of its watchlists was deleted, and the list then shows which.
watch(
  () => props.error,
  (error) => {
    if (error) void refresh()
  },
)

const rows = computed(() => {
  const listed = (data.value?.watchlists ?? []).map(({ id, name }) => ({ id, name }))
  const known = new Set(listed.map(({ id }) => id))
  const unlisted = held.value.filter((id) => !known.has(id))
  return [...listed, ...unlisted.map((id) => ({ id, name: unlistedWatchlistName(id, complete.value) }))]
})

const deletedSelected = computed(() => {
  const listed = new Set(data.value?.watchlists.map(({ id }) => id))
  return complete.value && selected.value.some((id) => !listed.has(id))
})

function toggle(id: string, event: Event) {
  const others = selected.value.filter((other) => other !== id)
  selected.value = (event.target as HTMLInputElement).checked ? [...others, id] : others
}
</script>

<template>
  <fieldset :aria-describedby="`${hintId} ${errorId}`" class="min-w-0 space-y-2">
    <legend :class="compact ? 'text-sm font-medium' : 'text-lg font-semibold'">Watchlists</legend>
    <p :id="hintId" class="text-muted-foreground" :class="compact ? 'text-xs' : 'text-sm'"><slot name="hint" /></p>
    <PageState :status="status" :message="message" loading-text="Loading watchlists..." @retry="reload">
      <p v-if="rows.length === 0" class="text-sm">This organization has no watchlists.</p>
      <div v-else class="max-h-64 space-y-2 overflow-y-auto rounded-md border p-3">
        <label v-for="row in rows" :key="row.id" class="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            class="size-4 shrink-0 accent-primary"
            :data-testid="`watchlist-${row.id}`"
            :checked="selected.includes(row.id)"
            :aria-invalid="error ? 'true' : undefined"
            @change="toggle(row.id, $event)"
          />
          <span class="min-w-0 wrap-anywhere">{{ row.name }}</span>
        </label>
      </div>
      <p v-if="!complete" class="mt-2 text-sm">
        Only the {{ MAX_WATCHLISTS }} newest watchlists are listed. Older ones that are selected stay selected.
      </p>
      <p v-if="deletedSelected" class="mt-2 text-sm"><slot name="deleted" /></p>
    </PageState>
    <p :id="errorId" class="text-sm text-destructive" :role="error ? 'alert' : undefined">{{ error }}</p>
  </fieldset>
</template>
