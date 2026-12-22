<!-- ABOUTME: Dialog around the form that creates a notification channel. -->
<!-- ABOUTME: Stays open while the request runs, and asks before it closes over unsaved changes. -->

<script setup lang="ts">
import { ref } from 'vue'
import ChannelForm from './ChannelForm.vue'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { mayLoseChanges } from '@/composables/useUnsavedChanges'
import type { components } from '@/lib/api/schema'

defineProps<{ open: boolean; orgId: string }>()

const emit = defineEmits<{
  'update:open': [open: boolean]
  created: [channel: components['schemas']['ChannelCreateEntry']]
  /** No answer came back, so the channel may be there. */
  unconfirmed: []
}>()

const saving = ref(false)

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayLoseChanges()))) emit('update:open', open)
}
</script>

<template>
  <Dialog :open="open" @update:open="onUpdateOpen">
    <DialogContent class="max-h-[calc(100dvh-2rem)] overflow-y-auto">
      <DialogHeader>
        <DialogTitle>New notification channel</DialogTitle>
        <DialogDescription>
          Alert rules and reports send their notifications to the channels you add to them.
        </DialogDescription>
      </DialogHeader>
      <ChannelForm
        v-model:saving="saving"
        :org-id="orgId"
        @saved="emit('created', $event)"
        @cancel="emit('update:open', false)"
        @unconfirmed="emit('unconfirmed')"
      />
    </DialogContent>
  </Dialog>
</template>
