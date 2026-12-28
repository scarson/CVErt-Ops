<!-- ABOUTME: The question whether to discard unsaved changes, for every form of the app. -->
<!-- ABOUTME: Mounted once beside the pages; useUnsavedChanges opens it and waits for the answer. -->

<script setup lang="ts">
import { ref, watch } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { answerUnsavedChanges, isAskingAboutChanges } from '@/composables/useUnsavedChanges'

// Rendered only while in use: dialogs stack in the order they are rendered, and the form that is
// asked about can be in one.
const rendered = ref(false)
const discarded = ref(false)

watch(isAskingAboutChanges, (asking) => {
  if (asking) rendered.value = true
})

function onUpdateOpen() {
  if (!discarded.value) answerUnsavedChanges(false)
}

// An open dialog keeps keyboard focus, so what the answer sets off waits until this one is gone.
function onClosed() {
  rendered.value = false
  if (discarded.value) answerUnsavedChanges(true)
  discarded.value = false
}
</script>

<template>
  <ConfirmDialog
    v-if="rendered"
    :open="isAskingAboutChanges && !discarded"
    title="Discard your changes?"
    description="What you changed here is not saved, and is lost if you go on."
    confirm-label="Discard changes"
    pending-label="Discarding..."
    cancel-label="Keep editing"
    :action="async () => null"
    @done="discarded = true"
    @update:open="onUpdateOpen"
    @closed="onClosed"
  />
</template>
