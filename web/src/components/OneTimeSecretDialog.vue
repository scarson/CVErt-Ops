<!-- ABOUTME: Shows a secret that no later request returns, and asks the user to confirm it is saved. -->
<!-- ABOUTME: Open while it has a secret; only Done closes it, so a stray key or click cannot lose the secret. -->

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useEventListener } from '@vueuse/core'
import CopyField from '@/components/CopyField.vue'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'

const props = defineProps<{
  /** The page must set it to null on close, which is what closes the dialog. */
  secret: string | null
  title: string
  description: string
  label: string
}>()

const emit = defineEmits<{ close: [] }>()

const saved = ref(false)

watch(
  () => props.secret,
  () => {
    saved.value = false
  },
)

// Most secrets come from an action confirmed or filled in in another dialog, whose controls are
// gone when this one closes. Focus then goes back to the last control used outside a dialog.
let opener: HTMLElement | null = null
useEventListener(document, 'focusin', (event) => {
  const target = event.target
  if (target instanceof HTMLElement && !target.closest('[role="dialog"], [role="alertdialog"], [role="menu"]')) {
    opener = target
  }
})

function focusOpener(event: Event) {
  if (!opener?.isConnected) return
  event.preventDefault()
  opener.focus()
}
</script>

<template>
  <Dialog :open="secret !== null">
    <DialogContent
      :show-close-button="false"
      @escape-key-down.prevent
      @interact-outside.prevent
      @close-auto-focus="focusOpener"
    >
      <DialogHeader>
        <DialogTitle>{{ title }}</DialogTitle>
        <DialogDescription>{{ description }}</DialogDescription>
      </DialogHeader>
      <div class="space-y-4">
        <CopyField :label="label" :value="secret ?? ''" testid="one-time-secret" />
        <p class="text-sm font-medium">This is the only time it is shown.</p>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="saved" type="checkbox" class="size-4 accent-primary" data-testid="secret-saved" />
          <span>I have saved it</span>
        </label>
      </div>
      <DialogFooter>
        <Button type="button" data-testid="secret-done" :disabled="!saved" @click="emit('close')">Done</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
