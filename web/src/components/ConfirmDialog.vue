<!-- ABOUTME: Asks before a destructive action, runs it, and shows its error inside the dialog. -->
<!-- ABOUTME: With a phrase, the user must type it exactly before the action can run. -->

<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { rememberFocus } from '@/lib/focus'

const props = defineProps<{
  open: boolean
  title: string
  description: string
  confirmLabel: string
  pendingLabel: string
  cancelLabel?: string
  phrase?: string
  /** Runs the action. Resolves to null on success, or to the error to show. */
  action: () => Promise<string | null>
}>()

const emit = defineEmits<{
  'update:open': [open: boolean]
  done: []
  /** The dialog has left the screen, and keyboard focus goes back to where it was. */
  closed: []
}>()

// The error slot shows an error that needs more than text, such as a link to what blocks the action.
defineSlots<{ error?: (props: { message: string }) => unknown }>()

const cancelId = useId()
const phraseId = useId()

const typed = ref('')
const error = ref('')
const pending = ref(false)
// Counts openings, so that an action started in one does not report to a later one.
let opening = 0

const canConfirm = computed(
  () => !pending.value && (!props.phrase || typed.value.trim() === props.phrase.trim()),
)

watch(
  () => props.open,
  () => {
    opening++
    typed.value = ''
    error.value = ''
    pending.value = false
  },
)

function onUpdateOpen(open: boolean) {
  if (!pending.value) emit('update:open', open)
}

function focusFirst() {
  document.getElementById(props.phrase ? phraseId : cancelId)?.focus()
}

async function confirm() {
  if (!canConfirm.value) return
  const startedIn = opening
  const returnFocus = rememberFocus()
  pending.value = true
  error.value = ''

  let failure: string | null
  try {
    failure = await props.action()
  } catch {
    failure = 'Something went wrong. Please try again.'
  }
  if (startedIn !== opening) return

  pending.value = false
  if (failure !== null) {
    error.value = failure
    await returnFocus()
    return
  }
  emit('done')
  emit('update:open', false)
}
</script>

<template>
  <AlertDialog :open="open" @update:open="onUpdateOpen">
    <!-- An error can quote names of 255 characters without a space. -->
    <AlertDialogContent
      class="max-h-[calc(100dvh-2rem)] overflow-y-auto wrap-anywhere"
      @open-auto-focus.prevent="focusFirst"
      @close-auto-focus="emit('closed')"
    >
      <AlertDialogHeader>
        <AlertDialogTitle>{{ title }}</AlertDialogTitle>
        <AlertDialogDescription>{{ description }}</AlertDialogDescription>
      </AlertDialogHeader>
      <div v-if="phrase" class="space-y-2">
        <label :for="phraseId" class="block text-sm">
          Type <strong class="font-semibold break-words whitespace-pre-wrap">{{ phrase }}</strong> to confirm
        </label>
        <Input
          :id="phraseId"
          v-model="typed"
          data-testid="confirm-phrase"
          autocomplete="off"
          spellcheck="false"
          :disabled="pending"
          @keydown.enter.prevent="confirm"
        />
      </div>
      <p v-if="error" class="text-sm text-destructive" role="alert" data-testid="confirm-error">
        <slot name="error" :message="error">{{ error }}</slot>
      </p>
      <AlertDialogFooter>
        <Button
          :id="cancelId"
          type="button"
          variant="outline"
          class="mt-2 sm:mt-0"
          data-testid="confirm-cancel"
          :disabled="pending"
          @click="onUpdateOpen(false)"
        >
          {{ cancelLabel ?? 'Cancel' }}
        </Button>
        <Button
          type="button"
          variant="destructive"
          data-testid="confirm-action"
          :disabled="!canConfirm"
          @click="confirm"
        >
          {{ pending ? pendingLabel : confirmLabel }}
        </Button>
      </AlertDialogFooter>
    </AlertDialogContent>
  </AlertDialog>
</template>
