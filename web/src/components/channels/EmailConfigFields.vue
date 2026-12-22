<!-- ABOUTME: The form field of an email channel: its recipients, one per line. -->
<!-- ABOUTME: The text is split into addresses by lib/channelConfig when the form is sent. -->

<script setup lang="ts">
import { useId } from 'vue'
import { Textarea } from '@/components/ui/textarea'
import type { ChannelFieldErrors, EmailDraft } from '@/lib/channelConfig'

const draft = defineModel<EmailDraft>({ required: true })
defineProps<{ errors: ChannelFieldErrors; disabled: boolean }>()

const id = useId()
</script>

<template>
  <div class="space-y-1.5">
    <label :for="id" class="block text-sm font-medium">Recipients</label>
    <Textarea
      :id="id"
      v-model="draft.recipients"
      rows="5"
      autocomplete="off"
      spellcheck="false"
      autocapitalize="off"
      required
      data-testid="recipients"
      :disabled="disabled"
      :aria-invalid="!!errors.recipients || undefined"
      :aria-describedby="errors.recipients ? `${id}-error` : `${id}-hint`"
    />
    <p :id="`${id}-hint`" class="text-xs text-muted-foreground">One email address per line, at most 50.</p>
    <p v-if="errors.recipients" :id="`${id}-error`" class="text-sm text-destructive" role="alert">
      {{ errors.recipients }}
    </p>
  </div>
</template>
