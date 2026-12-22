<!-- ABOUTME: Previous and Next buttons of a list paged by cursor. -->
<!-- ABOUTME: The page keeps the cursors (usePagination) and loads on each event. -->

<script setup lang="ts">
import { ChevronLeft, ChevronRight } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'

defineProps<{ hasPrev: boolean; hasNext: boolean; disabled?: boolean }>()

const emit = defineEmits<{ prev: []; next: [] }>()
</script>

<template>
  <div class="flex items-center justify-end gap-2">
    <Button
      data-testid="prev-page"
      variant="outline"
      size="sm"
      :disabled="disabled || !hasPrev"
      @click="emit('prev')"
    >
      <ChevronLeft class="mr-1 size-4" aria-hidden="true" />
      Previous
    </Button>
    <Button
      data-testid="next-page"
      variant="outline"
      size="sm"
      :disabled="disabled || !hasNext"
      @click="emit('next')"
    >
      Next
      <ChevronRight class="ml-1 size-4" aria-hidden="true" />
    </Button>
  </div>
</template>
