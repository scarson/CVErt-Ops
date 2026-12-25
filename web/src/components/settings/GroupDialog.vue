<!-- ABOUTME: Dialog for creating or editing an organization group. -->
<!-- ABOUTME: Emits 'saved' with the group entry on success; dual-mode based on group prop. -->

<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { MAYBE_SAVED, maybeCreated } from '@/lib/api/problems'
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

export interface GroupEntry {
  id: string
  name: string
  description: string
  created_at: string
}

const props = defineProps<{
  open: boolean
  group: GroupEntry | null
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  saved: [entry: GroupEntry]
  /** No answer came back, so the group may be there, or have the changes. */
  unconfirmed: []
  /** The dialog has left the screen. Unless the event is prevented, focus goes back to where it was. */
  closed: [event: Event]
}>()

const auth = useAuthStore()
const name = ref('')
const description = ref('')

const isEdit = computed(() => props.group !== null)

const { saving, summary: error, show, save } = useFormSave({
  locations: {},
  fallback: 'Failed to save group',
  unconfirmed: () => {
    emit('unconfirmed')
    return isEdit.value ? MAYBE_SAVED : maybeCreated('group')
  },
})

const differs = (text: string, stored = '') => text.trim() !== stored.trim()
const { mayClose } = useUnsavedChanges(
  () =>
    props.open &&
    (differs(name.value, props.group?.name) || differs(description.value, props.group?.description)),
)

function resetForm() {
  show({})
  if (props.group) {
    name.value = props.group.name
    description.value = props.group.description ?? ''
  } else {
    name.value = ''
    description.value = ''
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      resetForm()
    }
  },
  { immediate: true },
)

watch(
  () => props.group,
  () => {
    if (props.open) {
      resetForm()
    }
  },
)

async function handleSubmit() {
  if (!name.value.trim()) return

  const org_id = auth.activeOrgId!
  const { group } = props
  const body = {
    name: name.value.trim(),
    description: description.value.trim(),
  }

  const entry = await save(() =>
    group
      ? client.PATCH('/orgs/{org_id}/groups/{group_id}', {
          params: { path: { org_id, group_id: group.id } },
          body,
        })
      : client.POST('/orgs/{org_id}/groups', { params: { path: { org_id } }, body }),
  )
  if (!entry) return
  emit('saved', entry)
  emit('update:open', false)
}

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayClose()))) emit('update:open', open)
}
</script>

<template>
  <Dialog
    :open="props.open"
    @update:open="onUpdateOpen"
  >
    <DialogContent :show-close-button="true" @close-auto-focus="emit('closed', $event)">
      <DialogHeader>
        <DialogTitle>{{ isEdit ? 'Edit Group' : 'Create Group' }}</DialogTitle>
        <DialogDescription>
          {{ isEdit ? 'Update the group name and description.' : 'Create a group to organize members.' }}
        </DialogDescription>
      </DialogHeader>

      <div class="space-y-4 py-2">
        <div class="space-y-2">
          <Label for="group-name">Name</Label>
          <Input
            id="group-name"
            v-model="name"
            maxlength="255"
            data-testid="group-name-input"
            placeholder="Group name"
            :disabled="saving"
            :aria-invalid="!!error || undefined"
            :aria-describedby="error ? 'group-error' : undefined"
          />
        </div>

        <div class="space-y-2">
          <Label for="group-description">Description</Label>
          <Input
            id="group-description"
            v-model="description"
            :maxlength="MAX_DESCRIPTION"
            data-testid="group-description-input"
            placeholder="Optional description"
            :disabled="saving"
          />
        </div>

        <p v-if="error" id="group-error" class="text-sm text-destructive" role="alert" data-testid="group-error">
          {{ error }}
        </p>
      </div>

      <DialogFooter>
        <Button
          variant="outline"
          data-testid="cancel-group"
          :disabled="saving"
          @click="onUpdateOpen(false)"
        >
          Cancel
        </Button>
        <Button
          data-testid="group-submit-btn"
          :disabled="!name.trim() || saving"
          @click="handleSubmit"
        >
          {{ saving ? 'Saving...' : (isEdit ? 'Save' : 'Create') }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
