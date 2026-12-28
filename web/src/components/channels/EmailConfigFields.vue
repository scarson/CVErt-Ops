<!-- ABOUTME: The form field of an email channel: its recipients, one per line. -->
<!-- ABOUTME: The text is split into addresses by lib/channelConfig when the form is sent. -->

<script setup lang="ts">
import SettingsField from '@/components/identity/SettingsField.vue'
import { Textarea } from '@/components/ui/textarea'
import type { ChannelFieldErrors, EmailDraft } from '@/lib/channelConfig'

const draft = defineModel<EmailDraft>({ required: true })
defineProps<{ errors: ChannelFieldErrors; disabled: boolean }>()
</script>

<template>
  <SettingsField
    v-slot="field"
    label="Recipients"
    testid="recipients"
    hint="One email address per line, at most 50."
    :error="errors.recipients"
  >
    <Textarea
      v-bind="field"
      v-model="draft.recipients"
      rows="5"
      autocomplete="off"
      spellcheck="false"
      autocapitalize="off"
      required
      :disabled="disabled"
    />
  </SettingsField>
</template>
