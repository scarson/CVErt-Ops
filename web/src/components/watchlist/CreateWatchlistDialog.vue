<!-- ABOUTME: Dialog for creating a watchlist with name and optional description. -->
<!-- ABOUTME: Emits 'created' with the API response on success; shows 409/403 errors inline. -->

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { maybeCreated } from '@/lib/api/problems'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { MAX_DESCRIPTION } from '@/lib/textLimits'

export interface WatchlistEntry {
  id: string
  name: string
  description?: string
  group_id?: string
  item_count: number
  created_at: string
  updated_at: string
}

const props = defineProps<{
  open: boolean
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  created: [entry: WatchlistEntry]
  /** No answer came back, so the watchlist may be there. */
  unconfirmed: []
}>()

const auth = useAuthStore()
const name = ref('')
const description = ref('')

const { saving, summary: error, show, save } = useFormSave({
  locations: {},
  fallback: 'Failed to create watchlist',
  unconfirmed: () => {
    emit('unconfirmed')
    return maybeCreated('watchlist')
  },
})

const { mayClose } = useUnsavedChanges(
  () => props.open && [name.value, description.value].some((text) => text.trim() !== ''),
)

function resetForm() {
  name.value = ''
  description.value = ''
  show({})
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      resetForm()
    }
  },
)

async function handleCreate() {
  if (!name.value.trim()) return

  const entry = await save(() =>
    client.POST('/orgs/{org_id}/watchlists', {
      params: { path: { org_id: auth.activeOrgId! } },
      body: {
        name: name.value.trim(),
        description: description.value.trim() || null,
        group_id: null,
      },
    }),
  )
  if (!entry) return
  emit('created', entry)
  emit('update:open', false)
}

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayClose()))) emit('update:open', open)
}
</script>

<template>
  <Dialog
    :open="props.open"
    data-testid="create-watchlist-dialog"
    @update:open="onUpdateOpen"
  >
    <DialogContent :show-close-button="true">
      <DialogHeader>
        <DialogTitle>Create Watchlist</DialogTitle>
        <DialogDescription>
          Create a watchlist to track packages and products for vulnerabilities.
        </DialogDescription>
      </DialogHeader>

      <div class="space-y-4 py-2">
        <div class="space-y-2">
          <Label for="watchlist-name">Name</Label>
          <Input
            id="watchlist-name"
            v-model="name"
            maxlength="255"
            data-testid="watchlist-name-input"
            placeholder="e.g. Production Dependencies"
            :disabled="saving"
            :aria-invalid="!!error || undefined"
            :aria-describedby="error ? 'create-watchlist-error' : undefined"
          />
        </div>

        <div class="space-y-2">
          <Label for="watchlist-description">Description (optional)</Label>
          <Input
            id="watchlist-description"
            v-model="description"
            :maxlength="MAX_DESCRIPTION"
            data-testid="watchlist-description-input"
            placeholder="What does this watchlist track?"
            :disabled="saving"
          />
        </div>

        <p v-if="error" id="create-watchlist-error" class="text-sm text-destructive" role="alert" data-testid="create-error">
          {{ error }}
        </p>
      </div>

      <DialogFooter>
        <Button
          variant="outline"
          data-testid="cancel-watchlist"
          :disabled="saving"
          @click="onUpdateOpen(false)"
        >
          Cancel
        </Button>
        <Button
          data-testid="create-watchlist-btn"
          :disabled="!name.trim() || saving"
          @click="handleCreate"
        >
          {{ saving ? 'Creating...' : 'Create' }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
