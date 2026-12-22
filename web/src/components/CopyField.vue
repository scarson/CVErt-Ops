<!-- ABOUTME: A labelled read-only value with a Copy button. -->
<!-- ABOUTME: Where the clipboard is unavailable, selects the value for the user to copy. -->

<script setup lang="ts">
import { computed, useId, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useCopyText } from '@/composables/useCopyText'

const props = defineProps<{ label: string; value: string; testid: string }>()

const OUTCOMES = { none: '', copied: 'Copied', failed: 'Press Ctrl+C to copy' }

const inputId = useId()
const { copyState, copyText } = useCopyText()
const outcome = computed(() => OUTCOMES[copyState.value])

watch(
  () => props.value,
  () => {
    copyState.value = 'none'
  },
)

async function copy() {
  await copyText(props.value)
  if (copyState.value !== 'failed') return
  const input = document.getElementById(inputId) as HTMLInputElement | null
  input?.focus()
  input?.select()
}
</script>

<template>
  <div class="space-y-1.5">
    <label :for="inputId" class="block text-sm font-medium">{{ label }}</label>
    <div class="flex gap-2">
      <Input
        :id="inputId"
        :model-value="value"
        readonly
        class="font-mono"
        autocomplete="off"
        spellcheck="false"
        :data-testid="testid"
      />
      <Button
        type="button"
        variant="outline"
        :aria-label="`Copy ${label}`"
        :data-testid="`${testid}-copy`"
        @click="copy"
      >
        Copy
      </Button>
    </div>
    <p class="min-h-4 text-xs text-muted-foreground" role="status">{{ outcome }}</p>
  </div>
</template>
