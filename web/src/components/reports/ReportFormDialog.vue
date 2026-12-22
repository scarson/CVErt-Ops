<!-- ABOUTME: Dialog around the form that creates a scheduled report or changes one. -->
<!-- ABOUTME: Stays open while the request runs, and asks before it closes over unsaved changes. -->

<script setup lang="ts">
import { ref } from 'vue'
import ReportForm from './ReportForm.vue'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { mayLoseChanges } from '@/composables/useUnsavedChanges'
import type { Report } from '@/lib/reports'

defineProps<{
  open: boolean
  orgId: string
  /** The report to change. Without it, the form creates one. */
  report?: Report
}>()

const emit = defineEmits<{
  'update:open': [open: boolean]
  saved: [report: Report]
  /** The page may show old values: no answer came back, or the report was changed elsewhere. */
  outdated: []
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
        <DialogTitle>{{ report ? 'Edit report' : 'New report' }}</DialogTitle>
        <DialogDescription>
          <template v-if="report">Changes apply from the next run.</template>
          <template v-else>Once it is created, add the channels that receive it.</template>
        </DialogDescription>
      </DialogHeader>
      <ReportForm
        v-model:saving="saving"
        :org-id="orgId"
        :report="report"
        @saved="emit('saved', $event)"
        @cancel="emit('update:open', false)"
        @outdated="emit('outdated')"
      />
    </DialogContent>
  </Dialog>
</template>
