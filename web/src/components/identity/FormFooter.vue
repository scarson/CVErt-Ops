<!-- ABOUTME: The end of a settings form: messages that belong to no field, the Save button and the outcome. -->
<!-- ABOUTME: The outcome's element is always there, so that a screen reader announces each change of it. -->

<script setup lang="ts">
import { Button } from '@/components/ui/button'

defineProps<{
  /** Prefix of the test IDs: `sso-form` gives `sso-form-error`. */
  testid: string
  label: string
  saving: boolean
  error: string
  outcome: string
}>()
</script>

<template>
  <div class="space-y-3">
    <p v-if="error" class="text-sm text-destructive" role="alert" :data-testid="`${testid}-error`">
      {{ error }}
    </p>
    <div class="flex items-center gap-3">
      <Button type="submit" :disabled="saving" :data-testid="`${testid}-save`">
        {{ saving ? 'Saving...' : label }}
      </Button>
      <p class="text-sm text-muted-foreground" role="status" :data-testid="`${testid}-outcome`">
        {{ outcome }}
      </p>
    </div>
  </div>
</template>
