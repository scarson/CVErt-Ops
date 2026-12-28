<!-- ABOUTME: Labels one form control and ties its hint and error to it for screen readers. -->
<!-- ABOUTME: The control goes in the slot and takes the slot's attributes with v-bind. -->

<script setup lang="ts">
import { computed, useId } from 'vue'

const props = defineProps<{ label: string; testid: string; error?: string; hint?: string }>()

defineSlots<{ default: (attributes: Record<string, string | undefined>) => unknown }>()

const id = useId()

const attributes = computed(() => ({
  id,
  'data-testid': props.testid,
  'aria-invalid': props.error ? 'true' : undefined,
  'aria-describedby':
    [props.error && `${id}-error`, props.hint && `${id}-hint`].filter(Boolean).join(' ') || undefined,
}))
</script>

<template>
  <div class="space-y-1.5">
    <label :for="id" class="block text-sm font-medium">{{ label }}</label>
    <slot v-bind="attributes" />
    <p
      v-if="error"
      :id="`${id}-error`"
      class="text-sm text-destructive"
      role="alert"
      :data-testid="`${testid}-error`"
    >
      {{ error }}
    </p>
    <p v-if="hint" :id="`${id}-hint`" class="text-xs text-muted-foreground">{{ hint }}</p>
  </div>
</template>
