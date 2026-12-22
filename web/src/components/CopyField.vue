<!-- ABOUTME: A labelled read-only value with a Copy button. -->
<!-- ABOUTME: Where the clipboard is unavailable, selects the value for the user to copy. -->

<script setup lang="ts">
import { ref, useId, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

const props = defineProps<{ label: string; value: string; testid: string }>()

const inputId = useId()
const outcome = ref('')

watch(
  () => props.value,
  () => {
    outcome.value = ''
  },
)

async function copy() {
  // Browsers leave the clipboard undefined on plain-HTTP origins, whatever its type says.
  const clipboard = navigator.clipboard as Clipboard | undefined
  try {
    if (!clipboard) throw new Error('clipboard unavailable')
    await clipboard.writeText(props.value)
    outcome.value = 'Copied'
  } catch {
    const input = document.getElementById(inputId) as HTMLInputElement | null
    input?.focus()
    input?.select()
    outcome.value = 'Press Ctrl+C to copy'
  }
}
</script>

<template>
  <div class="space-y-1.5">
    <label :for="inputId" class="text-sm font-medium">{{ label }}</label>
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
