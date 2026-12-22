<!-- ABOUTME: Previous and Next buttons of a list paged by cursor. -->
<!-- ABOUTME: The page keeps the cursors (usePagination) and loads on each event. -->

<script setup lang="ts">
import { computed, useId, watch } from 'vue'
import { ChevronLeft, ChevronRight } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'

// `disabled` is for while a page loads. Render the buttons beside PageState, not inside it,
// where loading would remove them and keyboard focus with them.
const props = defineProps<{ hasPrev: boolean; hasNext: boolean; disabled?: boolean }>()

const emit = defineEmits<{ prev: []; next: [] }>()

const canPrev = computed(() => !props.disabled && props.hasPrev)
const canNext = computed(() => !props.disabled && props.hasNext)

const prevId = useId()
const nextId = useId()
// The button whose page is loading. Loading disables it, which takes keyboard focus from it.
let pressed: string | null = null

function press(id: string, direction: 'prev' | 'next') {
  pressed = document.activeElement?.id === id ? id : null
  if (direction === 'prev') emit('prev')
  else emit('next')
}

// Gives focus back once the button is enabled again, or to the other one at the end of the list.
watch(
  [canPrev, canNext, () => props.disabled],
  (_now, [, , wasDisabled]) => {
    if (pressed === null) return
    const focused = document.activeElement
    if (focused !== document.body && focused?.id !== pressed) {
      pressed = null
      return
    }
    const enabled = [canPrev.value && prevId, canNext.value && nextId].filter((id) => id !== false)
    const loaded = wasDisabled && !props.disabled
    const target = enabled.includes(pressed) ? pressed : loaded ? enabled[0] : undefined
    if (target === undefined) return
    pressed = null
    document.getElementById(target)?.focus()
  },
  { flush: 'post' },
)
</script>

<template>
  <div class="flex items-center justify-end gap-2">
    <Button
      :id="prevId"
      data-testid="prev-page"
      variant="outline"
      size="sm"
      :disabled="!canPrev"
      @click="press(prevId, 'prev')"
    >
      <ChevronLeft class="mr-1 size-4" aria-hidden="true" />
      Previous
    </Button>
    <Button
      :id="nextId"
      data-testid="next-page"
      variant="outline"
      size="sm"
      :disabled="!canNext"
      @click="press(nextId, 'next')"
    >
      Next
      <ChevronRight class="ml-1 size-4" aria-hidden="true" />
    </Button>
  </div>
</template>
